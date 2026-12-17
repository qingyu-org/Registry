package handlers

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"hubproxy/db"
	"hubproxy/utils"
)

// countingWriter wraps ResponseWriter to count written bytes.
type countingWriter struct {
	gin.ResponseWriter
	n int64
}

func (w *countingWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.n += int64(n)
	return n, err
}

func (w *countingWriter) WriteString(s string) (int, error) {
	n, err := w.ResponseWriter.WriteString(s)
	w.n += int64(n)
	return n, err
}

// trackDockerPull:
//
//	manifest → open/join uncounted cycle (no quota)
//	first blob → claim the cycle's billing slot and reserve one pull atomically
//	later blobs → same cycle until next manifest after count
//
// The claim lives on the pull session (billed flag), so parallel blobs of the
// same cycle cannot each consume quota. The reservation is held in the request
// context and settled by the response writer: committed on the first body byte,
// released (and the claim cleared) if the response ends without delivering any.
func trackDockerPull(c *gin.Context, imageName, registry, tag, eventType, reference string) (*db.PullSession, *db.QuotaError) {
	if imageName == "" {
		return nil, nil
	}
	if registry == "" {
		registry = "docker.io"
	}
	if tag == "" {
		if strings.HasPrefix(reference, "sha256:") {
			tag = "digest"
		} else if reference != "" {
			tag = reference
		} else {
			tag = "latest"
		}
	}
	ip := c.ClientIP()
	userID := accessUserFromContext(c)

	sess, _, err := db.FindOrCreatePullSession(ip, imageName, registry, tag, eventType, userID)
	if err != nil {
		fmt.Printf("pull session error: %v\n", err)
		return nil, nil
	}
	if sess == nil {
		return nil, nil
	}

	isBlob := eventType == "blobs" || eventType == "blob"
	if isBlob && sess.LayerCount == 0 {
		if qerr := admitPullForSession(c, ip, userID, sess.ID); qerr != nil {
			return nil, qerr
		}
	}
	c.Set("pull_session_id", sess.ID)
	return sess, nil
}

// ctxSessionAdmission holds the shared, per-pull-cycle reservation object that
// all parallel blob requests of one cycle attach to.
const ctxSessionAdmission = "session_admission"

// sessionAdmission coordinates the single quota reservation of a pull cycle
// across its parallel blob requests. The request that claimed the cycle's
// billing slot sets adm; every request of the cycle attaches (refs++) and a
// successful first byte marks the whole cycle as delivered. Only when the last
// request finishes is the reservation settled, using the shared success flag,
// so an owner that fails with zero bytes cannot discard a delivery made by a
// sibling request.
//
// Settlement runs outside the global map lock (database work must not block
// other cycles). A per-object `settling` state keeps a new request from
// attaching mid-settlement; it waits on `settled` and retries.
type sessionAdmission struct {
	sessionID string
	adm       *db.QuotaAdmission
	refs      int
	success   bool
	settling  bool
	settled   chan struct{}
}

var sessionAdmissions = struct {
	sync.Mutex
	m map[string]*sessionAdmission
}{m: map[string]*sessionAdmission{}}

func attachSessionAdmission(sessionID string) *sessionAdmission {
	for {
		sessionAdmissions.Lock()
		sa, ok := sessionAdmissions.m[sessionID]
		if ok && sa.settling {
			ch := sa.settled
			sessionAdmissions.Unlock()
			<-ch
			continue
		}
		if !ok {
			sa = &sessionAdmission{sessionID: sessionID}
			sessionAdmissions.m[sessionID] = sa
		}
		sa.refs++
		sessionAdmissions.Unlock()
		return sa
	}
}

// setAdmission binds a freshly claimed reservation to the shared cycle object.
// Only the request that won the billing claim calls it, so overwriting is safe
// and also covers the case where a previous attempt was already settled and
// released (the cycle is being retried after a failure).
func (sa *sessionAdmission) setAdmission(adm *db.QuotaAdmission) {
	if adm == nil {
		return
	}
	sessionAdmissions.Lock()
	defer sessionAdmissions.Unlock()
	// Only a replaced admission starts a new count; an initial bind keeps any
	// success already recorded by a sibling that finished before us.
	if sa.adm != nil {
		sa.success = false
	}
	sa.adm = adm
}

func (sa *sessionAdmission) markSuccess() {
	sessionAdmissions.Lock()
	sa.success = true
	adm := sa.adm
	sessionAdmissions.Unlock()
	if adm == nil {
		return
	}
	if err := adm.Commit(); err != nil {
		// The intent is sticky inside the admission: a later release retries
		// as a commit, so the delivery is never settled as zero.
		log.Printf("配额结算失败（pulls）：%v", err)
	}
}

// settle performs the database settlement for this object. The caller must
// already have set settling=true under the map lock with refs == 0.
func (sa *sessionAdmission) settle(adm *db.QuotaAdmission, success bool) error {
	if success {
		return adm.Commit()
	}
	return adm.Release()
}

// finishSettling clears the settling state and wakes waiters. Caller holds the
// map lock. Returns true when the settlement succeeded and the entry is idle.
func (sa *sessionAdmission) finishSettling(ok bool) {
	sa.settling = false
	if sa.settled != nil {
		close(sa.settled)
		sa.settled = nil
	}
	if ok {
		if cur, exists := sessionAdmissions.m[sa.sessionID]; exists && cur == sa {
			delete(sessionAdmissions.m, sa.sessionID)
		}
	}
}

// release detaches one request. The last request of the cycle settles the
// reservation according to whether any request delivered bytes. On failure the
// entry stays mapped (idle) so a later request of the same cycle can attach
// and upgrade the direction to commit, and the background queue retries it.
func (sa *sessionAdmission) release() {
	sessionAdmissions.Lock()
	if sa.refs > 0 {
		sa.refs--
	}
	if sa.refs > 0 {
		sessionAdmissions.Unlock()
		return
	}
	adm := sa.adm
	if adm == nil {
		sa.finishSettling(true)
		sessionAdmissions.Unlock()
		return
	}
	success := sa.success
	sa.settling = true
	sa.settled = make(chan struct{})
	sessionAdmissions.Unlock()

	err := sa.settle(adm, success)

	sessionAdmissions.Lock()
	sa.finishSettling(err == nil)
	sessionAdmissions.Unlock()

	if err != nil {
		log.Printf("配额结算失败（pulls，收尾）：%v", err)
		enqueueSettlement(pendingSettlement{sa: sa})
	}
}

// trySettle retries a failed settlement from the background queue. It is a
// no-op while requests are still attached: the active request will settle the
// shared object itself with the up-to-date success flag.
func (sa *sessionAdmission) trySettle() bool {
	sessionAdmissions.Lock()
	if sa.refs > 0 || sa.settling {
		sessionAdmissions.Unlock()
		return false
	}
	adm := sa.adm
	if adm == nil {
		sa.finishSettling(true)
		sessionAdmissions.Unlock()
		return true
	}
	success := sa.success
	sa.settling = true
	sa.settled = make(chan struct{})
	sessionAdmissions.Unlock()

	err := sa.settle(adm, success)

	sessionAdmissions.Lock()
	sa.finishSettling(err == nil)
	sessionAdmissions.Unlock()
	if err != nil {
		log.Printf("配额结算重试失败（pulls）：%v", err)
		return false
	}
	return true
}

// admitPullForSession claims the session's billing slot and reserves quota.
// A session that is already billed attaches to the existing shared admission,
// so parallel layers never consume extra quota and every request can commit
// the cycle's single reservation on success.
func admitPullForSession(c *gin.Context, ip string, userID int64, sessionID string) *db.QuotaError {
	if _, ok := c.Get(ctxPullAdmission); ok {
		return nil
	}
	if _, ok := c.Get(ctxSessionAdmission); ok {
		return nil
	}
	sa := attachSessionAdmission(sessionID)

	adm, alreadyBilled, qerr := db.AdmitPullForSession(userID, sessionID)
	if qerr != nil {
		sa.release()
		return qerr
	}
	if !alreadyBilled {
		sa.setAdmission(adm)
	}
	if userID <= 0 && !alreadyBilled && !globalLimiterExempt(ip) {
		rl := db.GlobalRuntime.GetRateLimit()
		if rl.PullLimit > 0 {
			n, err := db.CountPullsByIPInPeriod(ip, rl.PeriodHours)
			if err != nil {
				sa.release()
				return &db.QuotaError{Code: db.QuotaBackendDown, Reason: "配额服务暂不可用，请稍后重试"}
			}
			if n >= rl.PullLimit {
				sa.release()
				return &db.QuotaError{
					Code:   "IP_PULL_LIMIT",
					Reason: fmt.Sprintf("公共拉取次数超限（%d 次 / %g 小时）", rl.PullLimit, rl.PeriodHours),
				}
			}
		}
	}
	c.Set(ctxSessionAdmission, sa)
	return nil
}

// admitPull reserves one pull for the request's principal without binding it to
// a pull session. It is used by tests and direct callers; trackDockerPull uses
// the session-scoped admission so parallel blobs share one reservation.
func admitPull(c *gin.Context, ip string, userID int64) *db.QuotaError {
	if _, ok := c.Get(ctxPullAdmission); ok {
		return nil
	}
	if userID > 0 {
		adm, qerr := db.AdmitPull(userID)
		if qerr != nil {
			return qerr
		}
		c.Set(ctxPullAdmission, adm)
		return nil
	}
	if globalLimiterExempt(ip) {
		return nil
	}
	rl := db.GlobalRuntime.GetRateLimit()
	if rl.PullLimit <= 0 {
		return nil
	}
	n, err := db.CountPullsByIPInPeriod(ip, rl.PeriodHours)
	if err != nil {
		return &db.QuotaError{Code: db.QuotaBackendDown, Reason: "配额服务暂不可用，请稍后重试"}
	}
	if n >= rl.PullLimit {
		return &db.QuotaError{
			Code:   "IP_PULL_LIMIT",
			Reason: fmt.Sprintf("公共拉取次数超限（%d 次 / %g 小时）", rl.PullLimit, rl.PeriodHours),
		}
	}
	return nil
}

func isBlobEventForQuota(eventType string) bool {
	return eventType == "blob" || eventType == "blobs"
}

func recordPullBytes(c *gin.Context, eventType, reference string, bytes int64, statusCode int) {
	if isBlobEventForQuota(eventType) && bytes > 0 && statusCode >= 200 && statusCode < 400 {
		// A blob body was actually delivered: mark the shared pull-cycle
		// admission as successful (covers anonymous requests without a meter).
		commitPullAdmissionFrom(c)
	}
	id, ok := c.Get("pull_session_id")
	if !ok {
		return
	}
	sessionID, _ := id.(string)
	if sessionID == "" {
		return
	}
	if err := db.RecordPullEvent(sessionID, eventType, reference, bytes, statusCode); err != nil {
		fmt.Printf("record pull event error: %v\n", err)
	}
}

// CheckPullQuota is kept for callers that only need a yes/no answer. It is used
// by tests and by paths that do not hold a gin context.
func CheckPullQuota(ip string, userID int64) (bool, string) {
	if userID > 0 {
		u, err := db.GetUserByID(userID)
		if err != nil {
			return false, "用户无效"
		}
		if u.QuotaExempt {
			return true, ""
		}
		now := time.Now()
		used, reserved, err := db.ReadQuotaBucket(userID, db.MetricPulls, db.PeriodDay, now)
		if err != nil {
			return false, "配额服务暂不可用"
		}
		if u.DailyPullLimit > 0 && int(used+reserved) >= u.DailyPullLimit {
			return false, fmt.Sprintf("今日拉取次数已用尽（%d/%d）", used+reserved, u.DailyPullLimit)
		}
		return true, ""
	}
	if globalLimiterExempt(ip) {
		return true, ""
	}
	rl := db.GlobalRuntime.GetRateLimit()
	if rl.PullLimit <= 0 {
		return true, ""
	}
	n, err := db.CountPullsByIPInPeriod(ip, rl.PeriodHours)
	if err != nil {
		return true, ""
	}
	if n >= rl.PullLimit {
		return false, fmt.Sprintf("公共拉取次数超限（%d 次 / %g 小时）", rl.PullLimit, rl.PeriodHours)
	}
	return true, ""
}

// globalLimiterExempt reports whether an IP is exempt from the anonymous
// protection limits. It never exempts per-user quotas or permissions.
func globalLimiterExempt(ip string) bool {
	sec := db.GlobalRuntime.GetSecurity()
	return utils.IPInList(ip, sec.WhiteList)
}
