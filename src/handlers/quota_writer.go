package handlers

import (
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"hubproxy/db"
)

const (
	ctxPullAdmission = "pull_admission"
	ctxEgressMeter   = "egress_meter"
	ctxQuotaDenied   = "quota_denied"

	// egressBlockSize is how many bytes are reserved from the egress ledger at
	// a time. Larger blocks mean fewer SQLite writes; smaller blocks bound the
	// amount a crash can over-charge.
	egressBlockSize = 256 * 1024
)

// errQuotaExceeded aborts a streaming copy when the egress budget runs out.
var errQuotaExceeded = errors.New("egress quota exceeded")

type egressChunk struct {
	adm    *db.QuotaAdmission
	amount int64
	used   int64
}

// egressMeter charges bytes actually delivered to the client. It reserves the
// quota in blocks, commits each block once it is fully written and settles the
// remainder when the response ends.
type egressMeter struct {
	userID    int64
	chunks    []*egressChunk
	written   int64
	throttle  *bandwidthLimiter
	quotaErr  *db.QuotaError
	lastCheck time.Time
	denied    bool
}

func newEgressMeter(userID int64) *egressMeter {
	u, err := db.GetUserByID(userID)
	if err != nil {
		return nil
	}
	m := &egressMeter{userID: userID, lastCheck: time.Now()}
	if u.EgressBytesPerSecond > 0 {
		m.throttle = globalBandwidth.get(userID, u.EgressBytesPerSecond)
	}
	return m
}

func (m *egressMeter) available() int64 {
	var n int64
	for _, c := range m.chunks {
		n += c.amount - c.used
	}
	return n
}

// reserve ensures at least n bytes are available in the reservation queue. When
// the remaining budget is smaller than a full block, it falls back to reserving
// exactly what this write needs instead of failing on the block size.
func (m *egressMeter) reserve(n int64) *db.QuotaError {
	for m.available() < n {
		need := n - m.available()
		want := int64(egressBlockSize)
		if need > want {
			want = need
		}
		adm, qerr := db.AdmitEgress(m.userID, want)
		if qerr != nil {
			if need == want {
				return qerr
			}
			small, qerr2 := db.AdmitEgress(m.userID, need)
			if qerr2 != nil {
				return qerr
			}
			m.chunks = append(m.chunks, &egressChunk{adm: small, amount: need})
			continue
		}
		m.chunks = append(m.chunks, &egressChunk{adm: adm, amount: want})
	}
	return nil
}

// consume marks n delivered bytes against the reserved chunks, settling chunks
// that are now fully used.
func (m *egressMeter) consume(n int64) {
	left := n
	for _, c := range m.chunks {
		if left <= 0 {
			break
		}
		room := c.amount - c.used
		if room <= 0 {
			continue
		}
		take := left
		if take > room {
			take = room
		}
		c.used += take
		left -= take
		if c.used >= c.amount {
			if err := c.adm.Settle(c.amount); err != nil {
				log.Printf("配额结算失败（egress）：%v", err)
			}
		}
	}
	m.written += n
}

// settleAll commits what was actually written and releases the rest. Chunks
// whose settlement fails are kept so a later call can retry; clearing them
// would leave the reservation stuck until the period ends.
func (m *egressMeter) settleAll() {
	var pending []*egressChunk
	for _, c := range m.chunks {
		if err := c.adm.Settle(c.used); err != nil {
			log.Printf("配额结算失败（egress），保留待重试：%v", err)
			pending = append(pending, c)
		}
	}
	m.chunks = pending
}

// active reports whether the user may still transfer. It re-reads the account
// at most once per second so a suspension or expiry stops a live stream.
func (m *egressMeter) active() bool {
	now := time.Now()
	if now.Sub(m.lastCheck) < time.Second {
		return !m.denied
	}
	m.lastCheck = now
	u, err := db.GetUserByID(m.userID)
	if err != nil || u.AccountState(now) != db.StatusEnabled || u.MustChangePassword {
		m.denied = true
		return false
	}
	m.denied = false
	return true
}

// write meters one chunk of the response body.
func (m *egressMeter) write(w gin.ResponseWriter, p []byte) (int, error) {
	if len(p) == 0 {
		return w.Write(p)
	}
	if !m.active() {
		return 0, errQuotaExceeded
	}
	if qerr := m.reserve(int64(len(p))); qerr != nil {
		m.quotaErr = qerr
		return 0, errQuotaExceeded
	}
	if m.throttle != nil {
		m.throttle.wait(int64(len(p)))
	}
	n, err := w.Write(p)
	if n > 0 {
		m.consume(int64(n))
	}
	return n, err
}

// meterWriter wraps the gin response writer so every successful body byte is
// charged to the user's egress quota. The pull reservation is committed only
// after the first successful body write.
type meterWriter struct {
	gin.ResponseWriter
	meter   *egressMeter
	started bool
	onFirst func()
}

func (w *meterWriter) Write(p []byte) (int, error) {
	// Error responses are not charged against the quota.
	if w.ResponseWriter.Status() >= 400 {
		return w.ResponseWriter.Write(p)
	}
	n, err := w.meter.write(w.ResponseWriter, p)
	if n > 0 && !w.started {
		// A partial write (n>0 with an error) still delivered bytes, so the
		// pull is committed before the error is propagated.
		w.started = true
		if w.onFirst != nil {
			w.onFirst()
		}
	}
	if err != nil {
		// Nothing has been flushed yet: turn a pre-delivery quota failure into
		// a proper 429/503 instead of an empty 200.
		if !w.started && w.meter.quotaErr != nil {
			w.started = true
			w.writeQuotaError(w.meter.quotaErr)
		}
		return n, err
	}
	return n, err
}

// writeQuotaError writes a quota error body directly to the underlying writer.
// Both the Docker error array and the plain JSON fields are included so either
// kind of client can parse it.
func (w *meterWriter) writeQuotaError(qerr *db.QuotaError) {
	status := 429
	code := "TOOMANYREQUESTS"
	if qerr.Code == db.QuotaBackendDown {
		status = 503
		code = "UNAVAILABLE"
	}
	body := []byte(`{"error":` + quoteJSON(qerr.Reason) + `,"code":` + quoteJSON(qerr.Code) +
		`,"errors":[{"code":` + quoteJSON(code) + `,"message":` + quoteJSON(qerr.Reason) +
		`,"detail":{"reason":` + quoteJSON(qerr.Code) + `}}]}`)
	w.ResponseWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.ResponseWriter.WriteHeader(status)
	_, _ = w.ResponseWriter.Write(body)
}

func quoteJSON(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}

// WriteString routes through Write so string writes are metered too.
func (w *meterWriter) WriteString(s string) (int, error) {
	return w.Write([]byte(s))
}

// beginEgressMetering installs the metering writer for a user request. It
// returns a cleanup that settles the outstanding reservation.
func beginEgressMetering(c *gin.Context, userID int64) func() {
	if userID <= 0 {
		return func() {}
	}
	m := newEgressMeter(userID)
	if m == nil {
		return func() {}
	}
	c.Set(ctxEgressMeter, m)
	c.Writer = &meterWriter{
		ResponseWriter: c.Writer,
		meter:          m,
		onFirst:        func() { commitPullAdmissionFrom(c) },
	}
	return func() {
		m.settleAll()
		if m.quotaErr != nil {
			c.Set(ctxQuotaDenied, m.quotaErr)
		}
		// Chunks that could not be settled are retried in the background; the
		// meter keeps them too so a caller-driven settleAll can recover.
		for _, c := range m.chunks {
			enqueueSettlement(pendingSettlement{adm: c.adm, action: settleAmount, amount: c.used})
		}
	}
}

// commitPullAdmissionFrom converts the held pull reservation into usage. It is
// called after the first body byte of a response has been written.
func commitPullAdmissionFrom(c *gin.Context) {
	if v, ok := c.Get(ctxPullAdmission); ok {
		if adm, ok := v.(*db.QuotaAdmission); ok && adm != nil {
			if err := adm.Commit(); err != nil {
				log.Printf("配额结算失败（pulls）：%v", err)
				if err2 := adm.Commit(); err2 != nil {
					log.Printf("配额结算重试失败（pulls）：%v", err2)
				}
			}
		}
	}
	if v, ok := c.Get(ctxSessionAdmission); ok {
		if sa, ok := v.(*sessionAdmission); ok && sa != nil {
			sa.markSuccess()
		}
	}
}

// finalizePullAdmission releases a reservation that never delivered any bytes.
// Release is idempotent, so calling it after Commit is a no-op. For a shared
// pull-cycle reservation the last request to finish decides the outcome from
// whether any request of the cycle delivered bytes.
func finalizePullAdmission(c *gin.Context) {
	if v, ok := c.Get(ctxSessionAdmission); ok {
		if sa, ok := v.(*sessionAdmission); ok && sa != nil {
			sa.release()
		}
	}
	if v, ok := c.Get(ctxPullAdmission); ok {
		if adm, ok := v.(*db.QuotaAdmission); ok && adm != nil {
			if err := adm.Release(); err != nil {
				log.Printf("配额释放失败（pulls）：%v", err)
				settlePullAdmission(adm, adm.WantsCommit())
			}
		}
	}
}

// settlementAction selects how a queued settlement retries.
type settlementAction int

const (
	settleAmount  settlementAction = iota // Settle(amount)
	settleCommit                          // Commit()
	settleRelease                         // Release() — honours a sticky commit intent
)

// pendingSettlement is a settlement that failed when its request ended (for
// example during a transient SQLite read-only window). It is retried in the
// background so the reservation never stays stuck until the period resets.
type pendingSettlement struct {
	adm    *db.QuotaAdmission
	action settlementAction
	amount int64
	// sa, when set, means the item belongs to a shared pull-cycle admission.
	// The retry then settles through that object so it never releases while a
	// request is still attached or overrides a success flagged by a sibling.
	sa *sessionAdmission
}

var settlementQueue = struct {
	sync.Mutex
	items []pendingSettlement
}{}

var settlementRetryOnce sync.Once

func enqueueSettlement(s pendingSettlement) {
	if s.adm == nil && s.sa == nil {
		return
	}
	settlementQueue.Lock()
	settlementQueue.items = append(settlementQueue.items, s)
	settlementQueue.Unlock()
	settlementRetryOnce.Do(func() { go settlementRetryLoop() })
}

func settlementRetryLoop() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for range t.C {
		drainSettlements()
	}
}

// drainSettlements retries every queued settlement once and re-queues failures.
func drainSettlements() {
	settlementQueue.Lock()
	items := settlementQueue.items
	settlementQueue.items = nil
	settlementQueue.Unlock()
	for _, it := range items {
		settled := true
		if it.sa != nil {
			settled = it.sa.trySettle()
		} else {
			var err error
			switch it.action {
			case settleCommit:
				err = it.adm.Commit()
			case settleRelease:
				err = it.adm.Release()
			default:
				err = it.adm.Settle(it.amount)
			}
			settled = err == nil
		}
		if !settled {
			settlementQueue.Lock()
			settlementQueue.items = append(settlementQueue.items, it)
			settlementQueue.Unlock()
		}
	}
}

// settlePullAdmission queues a pull settlement that failed, preserving its
// direction (commit on success, release on failure) for the retry.
func settlePullAdmission(adm *db.QuotaAdmission, success bool) {
	if adm == nil {
		return
	}
	action := settleRelease
	if success {
		action = settleCommit
	}
	enqueueSettlement(pendingSettlement{adm: adm, action: action})
}

// ---- shared per-user bandwidth pacing ----

type bandwidthLimiter struct {
	mu   sync.Mutex
	rate int64
	next time.Time
}

func (b *bandwidthLimiter) wait(n int64) {
	if b.rate <= 0 || n <= 0 {
		return
	}
	d := time.Duration(float64(n) / float64(b.rate) * float64(time.Second))
	b.mu.Lock()
	now := time.Now()
	start := b.next
	if start.Before(now) {
		start = now
	}
	b.next = start.Add(d)
	b.mu.Unlock()
	if sleep := time.Until(start); sleep > 0 {
		time.Sleep(sleep)
	}
}

type bandwidthRegistry struct {
	mu       sync.Mutex
	limiters map[int64]*bandwidthLimiter
}

var globalBandwidth = &bandwidthRegistry{limiters: map[int64]*bandwidthLimiter{}}

func (r *bandwidthRegistry) get(userID, rate int64) *bandwidthLimiter {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.limiters[userID]
	if !ok {
		b = &bandwidthLimiter{rate: rate}
		r.limiters[userID] = b
		return b
	}
	b.rate = rate
	return b
}
