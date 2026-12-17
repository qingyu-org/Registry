package main

import (
	"embed"
	"fmt"
	"log"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"hubproxy/config"
	"hubproxy/db"
	"hubproxy/handlers"
	"hubproxy/utils"
)

//go:embed all:dist
var staticFiles embed.FS

var (
	globalLimiter    *utils.IPRateLimiter
	serviceStartTime = time.Now()
)

var Version = "dev"

func init() {
	for ext, typ := range map[string]string{
		".js":    "application/javascript; charset=utf-8",
		".mjs":   "application/javascript; charset=utf-8",
		".woff":  "font/woff",
		".woff2": "font/woff2",
		".map":   "application/json",
	} {
		_ = mime.AddExtensionType(ext, typ)
	}
}

func contentTypeFor(filename string) string {
	if ct := mime.TypeByExtension(path.Ext(filename)); ct != "" {
		return ct
	}
	return "application/octet-stream"
}

func serveEmbedFile(c *gin.Context, filename string) {
	data, err := staticFiles.ReadFile(filename)
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.Data(http.StatusOK, contentTypeFor(filename), data)
}

func serveSPA(c *gin.Context) {
	serveEmbedFile(c, "dist/index.html")
}

func registerFrontendRoutes(router *gin.Engine, enabled bool) {
	if !enabled {
		notFound := func(c *gin.Context) { c.Status(http.StatusNotFound) }
		router.GET("/", notFound)
		router.GET("/search", notFound)
		router.GET("/login", notFound)
		router.GET("/register", notFound)
		router.GET("/admin", notFound)
		router.GET("/admin/*path", notFound)
		router.GET("/assets/*filepath", notFound)
		router.GET("/favicon.ico", notFound)
		return
	}

	router.GET("/", serveSPA)
	router.GET("/search", serveSPA)
	router.GET("/login", serveSPA)
	router.GET("/register", serveSPA)
	router.GET("/admin", serveSPA)
	router.GET("/admin/*path", serveSPA)
	router.GET("/favicon.ico", func(c *gin.Context) {
		serveEmbedFile(c, "dist/favicon.ico")
	})
	router.GET("/assets/*filepath", func(c *gin.Context) {
		filepath := strings.TrimPrefix(c.Param("filepath"), "/")
		if filepath == "" || strings.Contains(filepath, "..") {
			c.Status(http.StatusNotFound)
			return
		}
		serveEmbedFile(c, path.Join("dist/assets", filepath))
	})
}

// isTokenSegment reports whether a path segment is (or percent-encodes) a
// personal access token. Encoding must be decoded first: a request for
// /v2/%41b12Cd34/ is routed as the same token and would otherwise leak a
// recoverable credential into the log.
func isTokenSegment(seg string) bool {
	if isAlnumToken(seg) {
		return true
	}
	if dec, err := url.PathUnescape(seg); err == nil && isAlnumToken(dec) {
		return true
	}
	return false
}

// redactRequestPath masks credentials that appear in request URLs before they
// reach the access log: personal access tokens embedded in Docker paths
// (/v2/TOKEN/... and /TOKEN/v2/...) and download tickets in query strings.
func redactRequestPath(rawPath, rawQuery string) string {
	path := rawPath
	trim := strings.TrimPrefix(path, "/")
	parts := strings.SplitN(trim, "/", 3)
	switch {
	case len(parts) >= 1 && isTokenSegment(parts[0]):
		rest := ""
		if len(parts) > 1 {
			rest = "/" + strings.Join(parts[1:], "/")
		}
		path = "/{token}" + rest
	case len(parts) >= 2 && parts[0] == "v2" && isTokenSegment(parts[1]):
		rest := ""
		if len(parts) > 2 {
			rest = "/" + parts[2]
		}
		path = "/v2/{token}" + rest
	}
	if rawQuery == "" {
		return path
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return path
	}
	changed := false
	for _, k := range []string{"token", "oauth_token"} {
		// Presence of the key matters, not its first value: ?token=&token=x
		// still carries a usable ticket in the second value.
		if _, ok := q[k]; ok {
			q[k] = []string{"redacted"}
			changed = true
		}
	}
	if !changed {
		return path + "?" + rawQuery
	}
	return path + "?" + q.Encode()
}

func redactingLogger() gin.HandlerFunc {
	return gin.LoggerWithFormatter(func(p gin.LogFormatterParams) string {
		// Path may already include the query string; take the path and query
		// from the request so the query is redacted exactly once.
		rawPath := p.Path
		rawQuery := ""
		if i := strings.Index(rawPath, "?"); i >= 0 {
			rawQuery = rawPath[i+1:]
			rawPath = rawPath[:i]
		}
		if p.Request != nil && p.Request.URL != nil {
			rawPath = p.Request.URL.EscapedPath()
			rawQuery = p.Request.URL.RawQuery
		}
		// Shadow the request so the original query string is not appended again.
		p.Request = nil
		return fmt.Sprintf("[GIN] %v | %3d | %13v | %15s | %-7s %s\n",
			p.TimeStamp.Format("2006/01/02 - 15:04:05"),
			p.StatusCode, p.Latency, p.ClientIP, p.Method,
			redactRequestPath(rawPath, rawQuery))
	})
}

func buildRouter(cfg *config.AppConfig) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	router := gin.New()
	router.Use(redactingLogger())
	utils.ConfigureTrustedProxies(router)

	router.Use(gin.CustomRecovery(func(c *gin.Context, recovered interface{}) {
		log.Printf("Panic 已恢复: %v", recovered)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Internal server error",
			"code":  "INTERNAL_ERROR",
		})
	}))

	router.Use(handlers.SecurityHeadersMiddleware())
	router.Use(utils.RateLimitMiddleware(globalLimiter))
	// registry-mirrors: https://host/TOKEN → /TOKEN/v2/... rewrite
	router.Use(handlers.NormalizeMirrorTokenPath())

	initHealthRoutes(router)
	handlers.InitImageTarRoutes(router)
	handlers.RegisterAdminRoutes(router)
	registerFrontendRoutes(router, cfg.Server.EnableFrontend)
	handlers.RegisterSearchRoute(router)

	router.Any("/token", handlers.ProxyDockerAuthGin)
	router.Any("/token/*path", handlers.ProxyDockerAuthGin)
	router.Any("/v2/*path", handlers.ProxyDockerRegistryGin)
	// registry-mirrors path prefix form (must stay specific; do not add /:token catch-all)
	router.Any("/:token/v2", handlers.ProxyDockerRegistryMirrorPrefix)
	router.Any("/:token/v2/*filepath", handlers.ProxyDockerRegistryMirrorPrefix)
	// 未匹配路由一律 404 JSON。GitHub 代理兜底已移除，不再有任何 catch-all 转发。
	router.NoRoute(func(c *gin.Context) {
		path := c.Request.URL.Path
		if strings.HasPrefix(path, "/api/") {
			c.JSON(http.StatusNotFound, gin.H{
				"error":   "接口不存在。若刚升级，请完全停止旧进程后用最新代码重启（go run .）",
				"code":    "NOT_FOUND",
				"path":    path,
				"version": Version,
			})
			return
		}
		// 浏览器/爬虫误访问 /TOKEN 或 /TOKEN/...（/TOKEN/v2 已注册，不会走到这里）：
		// 返回 404 JSON + noindex，避免个人令牌被搜索引擎索引。
		trim := strings.TrimPrefix(path, "/")
		parts := strings.SplitN(trim, "/", 3)
		if len(parts) >= 1 && isAlnumToken(parts[0]) {
			if len(parts) == 1 || (len(parts) >= 2 && parts[1] != "v2" && parts[1] != "token") {
				c.Header("X-Robots-Tag", "noindex, nofollow, noarchive")
				c.Header("Cache-Control", "no-store")
				c.JSON(http.StatusNotFound, gin.H{
					"error": "页面不存在",
					"code":  "NOT_FOUND",
					"hint":  "此路径仅用于 Docker 镜像拉取，请勿在浏览器中打开",
				})
				return
			}
		}
		c.JSON(http.StatusNotFound, gin.H{
			"error": "页面不存在",
			"code":  "NOT_FOUND",
		})
	})

	return router
}

func wireRuntimeCallbacks() {
	db.OnAccessUpdated = func(access db.AccessSettings) {
		utils.GlobalAccessController.SetAccessLists(access.WhiteList, access.BlackList)
		utils.ApplyProxyEnv(access.Proxy)
	}
	db.OnSecurityUpdated = func(sec db.SecuritySettings, rl db.RateLimitSettings) {
		if globalLimiter != nil {
			globalLimiter.UpdateSecurity(sec.WhiteList, sec.BlackList, rl.RequestLimit, rl.PeriodHours)
		}
	}
	db.OnProxyUpdated = utils.ApplyProxyEnv
}

func startMaintenanceJobs() {
	go func() {
		// login session cleanup + counted pull idle expire
		slow := time.NewTicker(10 * time.Minute)
		// manifest-only probe cleanup (default 60s)
		fast := time.NewTicker(20 * time.Second)
		defer slow.Stop()
		defer fast.Stop()
		for {
			select {
			case <-slow.C:
				_ = db.CleanupExpiredSessions()
				_ = db.ExpireIdlePullSessions()
				_ = db.CleanupManifestProbes()
			case <-fast.C:
				_ = db.CleanupManifestProbes()
			}
		}
	}()
	go func() {
		run := func() {
			if err := db.CleanupOldPullData(); err != nil {
				log.Printf("清理旧拉取数据失败: %v", err)
			}
		}
		run()
		for {
			now := time.Now()
			next := time.Date(now.Year(), now.Month(), now.Day(), 2, 0, 0, 0, now.Location())
			if !next.After(now) {
				next = next.Add(24 * time.Hour)
			}
			timer := time.NewTimer(time.Until(next))
			<-timer.C
			run()
		}
	}()
}

func main() {
	if err := config.LoadConfig(); err != nil {
		fmt.Printf("配置加载失败: %v\n", err)
		return
	}

	cfg := config.GetConfig()
	if err := db.Init(cfg.Server.DatabasePath); err != nil {
		fmt.Printf("数据库初始化失败: %v\n", err)
		return
	}
	defer db.Close()

	if err := db.EnsureDefaultAdmin(); err != nil {
		fmt.Printf("初始化管理员失败: %v\n", err)
		return
	}
	if err := db.SeedFromConfig(cfg); err != nil {
		fmt.Printf("初始化设置失败: %v\n", err)
		return
	}
	if err := db.SeedDemoPulls(); err != nil {
		fmt.Printf("演示数据写入失败: %v\n", err)
	}

	wireRuntimeCallbacks()
	// Apply SQLite-backed security/access (seeded from config.toml on first run)
	db.ApplyAccessToController()
	// HTTP clients pick up proxy env set by ApplyAccessToController
	utils.InitHTTPClients()
	globalLimiter = utils.InitGlobalLimiter()
	db.ApplySecurityToLimiter()
	handlers.InitDockerProxy()
	handlers.InitImageStreamer()
	handlers.InitDebouncer()
	startMaintenanceJobs()

	router := buildRouter(cfg)

	rl := db.GlobalRuntime.GetRateLimit()
	fmt.Printf("HubProxy 启动成功\n")
	fmt.Printf("监听地址: %s:%d\n", cfg.Server.Host, cfg.Server.Port)
	fmt.Printf("限流配置: %d请求/%g小时, 拉取会话上限 %d\n", rl.RequestLimit, rl.PeriodHours, rl.PullLimit)
	fmt.Printf("管理后台: http://%s:%d/admin （默认 admin / admin12346，首次请改密）\n",
		func() string {
			if cfg.Server.Host == "0.0.0.0" {
				return "127.0.0.1"
			}
			return cfg.Server.Host
		}(), cfg.Server.Port)
	if cfg.Server.EnableH2C {
		fmt.Printf("H2c: 已启用\n")
	}
	fmt.Printf("版本号: %s\n", Version)
	fmt.Printf("清羽镜像 · 清羽飞扬自建多源镜像（仅供自用）\n")

	server := &http.Server{
		Addr:         fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port),
		ReadTimeout:  60 * time.Second,
		WriteTimeout: 30 * time.Minute,
		IdleTimeout:  120 * time.Second,
	}

	if cfg.Server.EnableH2C {
		server.Handler = h2c.NewHandler(router, &http2.Server{
			MaxConcurrentStreams:         250,
			IdleTimeout:                  300 * time.Second,
			MaxReadFrameSize:             4 << 20,
			MaxUploadBufferPerConnection: 8 << 20,
			MaxUploadBufferPerStream:     2 << 20,
		})
	} else {
		server.Handler = router
	}

	if err := server.ListenAndServe(); err != nil {
		fmt.Printf("启动服务失败: %v\n", err)
	}
}

func isAlnumToken(s string) bool {
	if len(s) != 8 {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d秒", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%d分钟%d秒", int(d.Minutes()), int(d.Seconds())%60)
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%d小时%d分钟", int(d.Hours()), int(d.Minutes())%60)
	}

	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	return fmt.Sprintf("%d天%d小时", days, hours)
}

func getUptimeInfo() (time.Duration, float64, string) {
	uptime := time.Since(serviceStartTime)
	return uptime, uptime.Seconds(), formatDuration(uptime)
}

func initHealthRoutes(router *gin.Engine) {
	router.GET("/ready", func(c *gin.Context) {
		_, uptimeSec, uptimeHuman := getUptimeInfo()
		c.JSON(http.StatusOK, gin.H{
			"ready":           true,
			"service":         "qingyu-mirror",
			"name":            "清羽镜像",
			"version":         Version,
			"features":        []string{"user_token", "user_console", "feature_toggles", "mirror_path_prefix"},
			"start_time_unix": serviceStartTime.Unix(),
			"uptime_sec":      uptimeSec,
			"uptime_human":    uptimeHuman,
		})
	})
}
