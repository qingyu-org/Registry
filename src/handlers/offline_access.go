package handlers

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"hubproxy/db"
	"hubproxy/utils"
)

// resolveOfflinePrincipal determines who is making an offline request. No
// credentials at all means anonymous (0). Explicit credentials that are invalid,
// expired, disabled or unverifiable are rejected — they are never downgraded to
// anonymous access.
func resolveOfflinePrincipal(c *gin.Context) (int64, bool) {
	token := extractBearer(c)
	if token == "" {
		return 0, true
	}
	if len(token) > 128 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "未登录或会话已过期", "code": "UNAUTHORIZED"})
		return 0, false
	}
	_, u, err := db.GetSessionByToken(token)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "未登录或会话已过期", "code": "UNAUTHORIZED"})
		return 0, false
	}
	switch u.AccountState(time.Now()) {
	case db.StatusDisabled:
		c.JSON(http.StatusForbidden, gin.H{"error": "账号已被停用", "code": "ACCOUNT_DISABLED"})
		return 0, false
	case "expired":
		c.JSON(http.StatusForbidden, gin.H{"error": "账号已过期", "code": "ACCOUNT_EXPIRED"})
		return 0, false
	}
	if u.MustChangePassword {
		c.JSON(http.StatusForbidden, gin.H{"error": "请先修改默认密码后再使用资源", "code": "MUST_CHANGE_PASSWORD"})
		return 0, false
	}
	return u.ID, true
}

// ensureRegistryGloballyEnabled enforces the global registry switches (Docker
// Hub toggle and per-registry Enabled) for every entry point, not just Docker.
func ensureRegistryGloballyEnabled(c *gin.Context, registryDomain string) bool {
	canonical := db.NormalizeRegistryDomain(registryDomain)
	if canonical == "docker.io" {
		if !db.GlobalRuntime.GetFeatures().DockerHub {
			c.JSON(http.StatusForbidden, gin.H{"error": "Docker Hub 加速已关闭", "code": "REGISTRY_DENIED"})
			return false
		}
		return true
	}
	reg, ok := db.GlobalRuntime.GetRegistry(canonical)
	if !ok || !reg.Enabled {
		c.JSON(http.StatusForbidden, gin.H{
			"error": fmt.Sprintf("Registry %s 已关闭或未配置", canonical),
			"code":  "REGISTRY_DENIED",
		})
		return false
	}
	return true
}

// offlineTarget splits an image reference into its registry host and repository.
// A reference without an explicit host is served from Docker Hub.
func offlineTarget(imageRef string) (registryDomain, repository string) {
	ref := trimTagOrDigest(strings.TrimSpace(imageRef))
	parts := splitSlash(ref)
	if len(parts) > 1 && looksLikeRegistryHost(parts[0]) {
		return parts[0], joinSlash(parts[1:])
	}
	return "docker.io", ref
}

// sessionUserID returns the signed-in user id, or 0 when the request has no
// usable credentials. Callers that must distinguish "anonymous" from "explicit
// but invalid credentials" should use resolveOfflinePrincipal instead.
func sessionUserID(c *gin.Context) int64 {
	token := extractBearer(c)
	if token == "" || len(token) > 128 {
		return 0
	}
	_, u, err := db.GetSessionByToken(token)
	if err != nil {
		return 0
	}
	if u.AccountState(time.Now()) != db.StatusEnabled || u.MustChangePassword {
		return 0
	}
	return u.ID
}

// enforceOfflineAccess checks the global registry switches and the user's
// permissions for every image in an offline download. Anonymous downloads are
// governed by public_offline, but an explicit credential that could not be
// resolved is always rejected rather than treated as anonymous.
func enforceOfflineAccess(c *gin.Context, userID int64, images []string) bool {
	if userID <= 0 {
		if extractBearer(c) != "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "未登录或会话已过期", "code": "UNAUTHORIZED"})
			return false
		}
		if !db.GlobalRuntime.GetFeatures().PublicOffline {
			c.JSON(http.StatusForbidden, gin.H{
				"error": "离线镜像下载需要登录后使用",
				"code":  "OFFLINE_REQUIRES_LOGIN",
			})
			return false
		}
	}
	var u *db.User
	if userID > 0 {
		var err error
		u, err = db.GetUserByID(userID)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "用户无效", "code": "UNAUTHORIZED"})
			return false
		}
	}
	now := time.Now()
	for _, img := range images {
		reg, repo := offlineTarget(img)
		if !ensureRegistryGloballyEnabled(c, reg) {
			return false
		}
		if u == nil {
			continue
		}
		dec := db.EvaluateResourceAccess(u, c.ClientIP(), reg, repo, now)
		if !dec.Allowed {
			status := http.StatusForbidden
			if dec.Reason == db.QuotaBackendDown {
				status = http.StatusServiceUnavailable
			}
			c.JSON(status, gin.H{"error": dec.Detail, "code": dec.Reason})
			return false
		}
	}
	return true
}

// reserveOfflinePulls reserves one pull per image in a single atomic admission.
// The caller commits after the stream succeeds and releases on failure, so a
// refused or failed batch never charges any quota.
func reserveOfflinePulls(c *gin.Context, userID int64, n int) (*db.QuotaAdmission, bool) {
	if userID <= 0 || n <= 0 {
		return nil, true
	}
	adm, qerr := db.AdmitPulls(userID, n)
	if qerr != nil {
		denyJSONQuota(c, qerr)
		return nil, false
	}
	return adm, true
}

// admitOfflinePulls reserves and immediately commits n pulls in one atomic
// admission. The download handlers hold the reservation instead and commit it
// only after a successful stream; this helper is kept for direct callers.
func admitOfflinePulls(c *gin.Context, userID int64, n int) bool {
	adm, ok := reserveOfflinePulls(c, userID, n)
	if !ok {
		return false
	}
	if adm != nil {
		if err := adm.Commit(); err != nil {
			log.Printf("配额结算失败（离线批量）：%v", err)
			return false
		}
	}
	return true
}

// acquireOfflineTransfer applies the user's request rate limit and concurrency
// slot to an offline tar stream, sharing the same counters as Docker transfers.
func acquireOfflineTransfer(c *gin.Context, userID int64) (func(), bool) {
	if userID <= 0 {
		return func() {}, true
	}
	u, err := db.GetUserByID(userID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "用户无效", "code": "UNAUTHORIZED"})
		return func() {}, false
	}
	if state := u.AccountState(time.Now()); state != db.StatusEnabled {
		c.JSON(http.StatusForbidden, gin.H{"error": accountDeniedMessage(state), "code": "ACCOUNT_DENIED"})
		return func() {}, false
	}
	if !db.AllowRequest(userID, u.RequestRatePerSecond, u.RequestBurst) {
		denyJSONQuota(c, &db.QuotaError{Code: "REQUEST_RATE_LIMIT", Reason: "请求过于频繁，请稍后重试"})
		return func() {}, false
	}
	if !db.AcquireTransfer(userID, u.MaxConcurrentTransfers) {
		denyJSONQuota(c, &db.QuotaError{Code: "CONCURRENCY_LIMIT", Reason: "并发传输数已达上限，请稍后重试"})
		return func() {}, false
	}
	return func() { db.ReleaseTransfer(userID) }, true
}

// denyJSONQuota writes a JSON quota error for the /api/image endpoints.
func denyJSONQuota(c *gin.Context, qerr *db.QuotaError) {
	if qerr == nil {
		return
	}
	if qerr.Code == db.QuotaBackendDown {
		c.Header("Retry-After", "5")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": qerr.Reason, "code": qerr.Code})
		return
	}
	retry := 60
	if !qerr.ResetsAt.IsZero() {
		if d := time.Until(qerr.ResetsAt); d > 0 {
			retry = int(d.Seconds())
		}
	}
	c.Header("Retry-After", itoa(retry))
	c.JSON(http.StatusTooManyRequests, gin.H{
		"error":       qerr.Reason,
		"code":        qerr.Code,
		"retry_after": retry,
	})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// UserPrepareImageDownload prepares a single-image offline download ticket for
// the signed-in user. The browser calls this with the session cookie, then
// follows the returned URL to /api/image/download.
func UserPrepareImageDownload(c *gin.Context) {
	u := currentUser(c)
	var req struct {
		Image      string `json:"image" binding:"required"`
		Platform   string `json:"platform"`
		Compressed *bool  `json:"compressed"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数无效", "code": "BAD_REQUEST"})
		return
	}
	imageRef := strings.TrimSpace(req.Image)
	if !strings.Contains(imageRef, ":") && !strings.Contains(imageRef, "@") {
		imageRef += ":latest"
	}
	if !enforceOfflineAccess(c, u.ID, []string{imageRef}) {
		return
	}
	if allowed, reason := utils.GlobalAccessController.CheckDockerAccess(imageRef); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	compressed := true
	if req.Compressed != nil {
		compressed = *req.Compressed
	}
	ip, userAgent := getClientIdentity(c)
	ticket, err := singleDownloadTokens.create(SingleDownloadRequest{
		Image:               imageRef,
		Platform:            req.Platform,
		UseCompressedLayers: compressed,
		UserID:              u.ID,
	}, ip, userAgent)
	if err != nil {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
		return
	}
	q := url.Values{}
	q.Set("image", imageRef)
	q.Set("token", ticket)
	c.JSON(http.StatusOK, gin.H{"download_url": "/api/image/download?" + q.Encode()})
}

// UserPrepareImageBatch prepares a batch download ticket for the signed-in user.
func UserPrepareImageBatch(c *gin.Context) {
	u := currentUser(c)
	var req struct {
		Images              []string `json:"images" binding:"required"`
		Platform            string   `json:"platform"`
		UseCompressedLayers *bool    `json:"useCompressedLayers"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数无效", "code": "BAD_REQUEST"})
		return
	}
	if len(req.Images) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "镜像列表不能为空"})
		return
	}
	images := make([]string, len(req.Images))
	for i, img := range req.Images {
		img = strings.TrimSpace(img)
		if !strings.Contains(img, ":") && !strings.Contains(img, "@") {
			img += ":latest"
		}
		images[i] = img
	}
	if !enforceOfflineAccess(c, u.ID, images) {
		return
	}
	for _, img := range images {
		if allowed, reason := utils.GlobalAccessController.CheckDockerAccess(img); !allowed {
			c.JSON(http.StatusForbidden, gin.H{"error": reason})
			return
		}
	}
	compressed := true
	if req.UseCompressedLayers != nil {
		compressed = *req.UseCompressedLayers
	}
	ip, userAgent := getClientIdentity(c)
	ticket, err := batchDownloadTokens.create(BatchDownloadRequest{
		Images:              images,
		Platform:            req.Platform,
		UseCompressedLayers: compressed,
		UserID:              u.ID,
	}, ip, userAgent)
	if err != nil {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"download_url": "/api/image/batch?token=" + ticket})
}
