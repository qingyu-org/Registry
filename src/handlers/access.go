package handlers

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"hubproxy/db"
)

func accountDeniedMessage(state string) string {
	switch state {
	case db.StatusDisabled:
		return "账号已被停用"
	case "expired":
		return "账号已过期"
	default:
		return "账号不可用"
	}
}

// allowUserRequest applies the per-user account state and request rate limit.
// It is called for every authenticated registry request before any work is done.
func allowUserRequest(c *gin.Context, userID int64) bool {
	u, err := db.GetUserByID(userID)
	if err != nil {
		denyDockerAuth(c, "访问令牌无效或已重置")
		return false
	}
	if state := u.AccountState(time.Now()); state != db.StatusEnabled {
		denyDockerForbidden(c, accountDeniedMessage(state))
		return false
	}
	if u.MustChangePassword {
		denyDockerForbidden(c, "请先修改默认密码后再使用访问令牌")
		return false
	}
	if !db.AllowRequest(userID, u.RequestRatePerSecond, u.RequestBurst) {
		c.Header("Retry-After", "1")
		denyDockerQuota(c, &db.QuotaError{Code: "REQUEST_RATE_LIMIT", Reason: "请求过于频繁，请稍后重试"})
		return false
	}
	return true
}

// enforceUserAccess evaluates the user's registry, repository, IP and account
// permissions for a resolved target. Anonymous requests are not affected.
func enforceUserAccess(c *gin.Context, registryDomain, repository string) bool {
	userID := accessUserFromContext(c)
	if userID <= 0 {
		return true
	}
	u, err := db.GetUserByID(userID)
	if err != nil {
		denyDockerAuth(c, "访问令牌无效或已重置")
		return false
	}
	dec := db.EvaluateResourceAccess(u, c.ClientIP(), registryDomain, repository, time.Now())
	if dec.Allowed {
		return true
	}
	if dec.Reason == db.QuotaBackendDown {
		denyDockerUnavailable(c, dec.Detail)
		return false
	}
	denyDockerForbidden(c, dec.Detail)
	return false
}

// denyDockerQuota writes a Docker-compatible 429 (or 503 when the quota backend
// cannot be reached) so the client can back off instead of retrying blindly.
func denyDockerQuota(c *gin.Context, qerr *db.QuotaError) {
	if qerr == nil {
		return
	}
	if qerr.Code == db.QuotaBackendDown {
		denyDockerUnavailable(c, qerr.Reason)
		return
	}
	retry := int64(60)
	if !qerr.ResetsAt.IsZero() {
		if d := time.Until(qerr.ResetsAt); d > 0 {
			retry = int64(d.Seconds())
		}
	}
	c.Header("Docker-Distribution-API-Version", "registry/2.0")
	c.Header("Retry-After", strconv.FormatInt(retry, 10))
	detail := gin.H{"reason": qerr.Code}
	if !qerr.ResetsAt.IsZero() {
		detail["resets_at"] = qerr.ResetsAt.UTC().Format(time.RFC3339)
	}
	c.JSON(http.StatusTooManyRequests, gin.H{
		"errors": []gin.H{{
			"code":    "TOOMANYREQUESTS",
			"message": qerr.Reason,
			"detail":  detail,
		}},
	})
}

func denyDockerUnavailable(c *gin.Context, msg string) {
	c.Header("Docker-Distribution-API-Version", "registry/2.0")
	c.Header("Retry-After", "5")
	c.JSON(http.StatusServiceUnavailable, gin.H{
		"errors": []gin.H{{
			"code":    "UNAVAILABLE",
			"message": msg,
			"detail":  gin.H{"reason": db.QuotaBackendDown},
		}},
	})
}

// acquireTransferSlot takes a concurrency slot for a blob transfer.
func acquireTransferSlot(c *gin.Context) (func(), bool) {
	userID := accessUserFromContext(c)
	if userID <= 0 {
		return func() {}, true
	}
	u, err := db.GetUserByID(userID)
	if err != nil {
		denyDockerAuth(c, "访问令牌无效或已重置")
		return func() {}, false
	}
	if !db.AcquireTransfer(userID, u.MaxConcurrentTransfers) {
		c.Header("Retry-After", "2")
		denyDockerQuota(c, &db.QuotaError{Code: "CONCURRENCY_LIMIT", Reason: "并发传输数已达上限，请稍后重试"})
		return func() {}, false
	}
	return func() { db.ReleaseTransfer(userID) }, true
}
