package handlers

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"hubproxy/db"
)

// AdminGetUserPolicy returns a user's full quota + permission configuration.
func AdminGetUserPolicy(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的用户 ID", "code": "BAD_REQUEST"})
		return
	}
	user, err := db.GetUserByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在", "code": "NOT_FOUND"})
		return
	}
	policy, err := db.GetUserPolicy(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error(), "code": "INTERNAL_ERROR"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": user, "policy": policy})
}

// AdminPutUserPolicy replaces a user's permission configuration. Omitted fields
// keep their current value; the whole update is one transaction.
func AdminPutUserPolicy(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的用户 ID", "code": "BAD_REQUEST"})
		return
	}
	var req struct {
		RegistryMode           *string         `json:"registry_mode"`
		RegistryGrants         *[]string       `json:"registry_grants"`
		ImageMode              *string         `json:"image_mode"`
		ImageRules             *[]db.ImageRule `json:"image_rules"`
		AdminIPMode            *string         `json:"admin_ip_mode"`
		AdminIPRules           *[]string       `json:"admin_ip_rules"`
		QuotaExempt            *bool           `json:"quota_exempt"`
		DailyPullLimit         *int            `json:"daily_pull_limit"`
		MonthlyPullLimit       *int            `json:"monthly_pull_limit"`
		DailyEgressBytes       *int64          `json:"daily_egress_bytes"`
		MonthlyEgressBytes     *int64          `json:"monthly_egress_bytes"`
		MaxConcurrentTransfers *int            `json:"max_concurrent_transfers"`
		RequestRatePerSecond   *int            `json:"request_rate_per_second"`
		RequestBurst           *int            `json:"request_burst"`
		EgressBytesPerSecond   *int64          `json:"egress_bytes_per_second"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数无效", "code": "BAD_REQUEST"})
		return
	}
	patch := db.UserPolicyPatch{
		RegistryMode:           req.RegistryMode,
		RegistryGrants:         req.RegistryGrants,
		ImageMode:              req.ImageMode,
		ImageRules:             req.ImageRules,
		AdminIPMode:            req.AdminIPMode,
		AdminIPRules:           req.AdminIPRules,
		QuotaExempt:            req.QuotaExempt,
		DailyPullLimit:         req.DailyPullLimit,
		MonthlyPullLimit:       req.MonthlyPullLimit,
		DailyEgressBytes:       req.DailyEgressBytes,
		MonthlyEgressBytes:     req.MonthlyEgressBytes,
		MaxConcurrentTransfers: req.MaxConcurrentTransfers,
		RequestRatePerSecond:   req.RequestRatePerSecond,
		RequestBurst:           req.RequestBurst,
		EgressBytesPerSecond:   req.EgressBytesPerSecond,
	}
	before, _ := json.Marshal(mustUserPolicy(id))
	if err := db.UpdateUserPolicy(id, patch); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "code": "BAD_REQUEST"})
		return
	}
	after, _ := json.Marshal(mustUserPolicy(id))
	actor := currentUser(c)
	_ = db.RecordAudit(actor.ID, id, "user.policy.update", "ok", "", string(before), string(after), c.ClientIP())
	user, _ := db.GetUserByID(id)
	policy, _ := db.GetUserPolicy(id)
	c.JSON(http.StatusOK, gin.H{"user": user, "policy": policy})
}

func mustUserPolicy(id int64) *db.UserPolicy {
	p, err := db.GetUserPolicy(id)
	if err != nil {
		return &db.UserPolicy{UserID: id}
	}
	return p
}

// AdminGetUserUsage returns a user's current quota snapshot.
func AdminGetUserUsage(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的用户 ID", "code": "BAD_REQUEST"})
		return
	}
	if _, err := db.GetUserByID(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在", "code": "NOT_FOUND"})
		return
	}
	snap, err := db.GetQuotaSnapshot(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error(), "code": "INTERNAL_ERROR"})
		return
	}
	c.JSON(http.StatusOK, snap)
}

// AdminPolicyEvaluation simulates an access decision without touching quota or
// calling any upstream registry.
func AdminPolicyEvaluation(c *gin.Context) {
	var req struct {
		UserID   int64  `json:"user_id" binding:"required"`
		IP       string `json:"ip"`
		Image    string `json:"image"`
		Registry string `json:"registry"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数无效", "code": "BAD_REQUEST"})
		return
	}
	u, err := db.GetUserByID(req.UserID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在", "code": "NOT_FOUND"})
		return
	}
	registryDomain, repository := splitImageTarget(req.Registry, req.Image)
	ip := req.IP
	if ip == "" {
		ip = c.ClientIP()
	}
	dec := db.EvaluateResourceAccess(u, ip, registryDomain, repository, time.Now())
	c.JSON(http.StatusOK, gin.H{
		"allowed":    dec.Allowed,
		"reason":     dec.Reason,
		"detail":     dec.Detail,
		"registry":   db.NormalizeRegistryDomain(registryDomain),
		"repository": db.NormalizeRepository(registryDomain, repository),
		"ip":         ip,
	})
}

// splitImageTarget splits "ghcr.io/org/app" into its registry and repository.
// A target without a registry host falls back to Docker Hub.
func splitImageTarget(registryDomain, image string) (string, string) {
	if registryDomain != "" {
		return registryDomain, image
	}
	image = trimTagOrDigest(image)
	parts := splitSlash(image)
	if len(parts) > 1 && looksLikeRegistryHost(parts[0]) {
		return parts[0], joinSlash(parts[1:])
	}
	return "docker.io", image
}

func trimTagOrDigest(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '@' {
			return s[:i]
		}
	}
	lastSlash := -1
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '/' {
			lastSlash = i
			break
		}
	}
	for i := len(s) - 1; i > lastSlash; i-- {
		if s[i] == ':' {
			return s[:i]
		}
	}
	return s
}

func splitSlash(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func joinSlash(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += "/"
		}
		out += p
	}
	return out
}

func looksLikeRegistryHost(seg string) bool {
	if seg == "localhost" {
		return true
	}
	for i := 0; i < len(seg); i++ {
		if seg[i] == '.' || seg[i] == ':' {
			return true
		}
	}
	return false
}

// AdminListAuditEvents returns recent audit entries.
func AdminListAuditEvents(c *gin.Context) {
	subjectID, _ := strconv.ParseInt(c.Query("subject_user_id"), 10, 64)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	items, total, err := db.ListAuditEvents(subjectID, limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error(), "code": "INTERNAL_ERROR"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": total})
}
