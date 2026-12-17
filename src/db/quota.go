package db

import (
	"database/sql"
	"fmt"
	"sync"
	"time"
)

// Quota metrics and periods stored in quota_buckets.
const (
	MetricPulls       = "pulls"
	MetricEgressBytes = "egress_bytes"

	PeriodDay   = "day"
	PeriodMonth = "month"
)

// Quota error codes surfaced to HTTP handlers.
const (
	QuotaDailyPullLimit   = "DAILY_PULL_LIMIT"
	QuotaMonthlyPullLimit = "MONTHLY_PULL_LIMIT"
	QuotaTrafficLimit     = "TRAFFIC_LIMIT"
	QuotaBackendDown      = "QUOTA_BACKEND_UNAVAILABLE"
)

// QuotaError describes why an admission was refused. Limit/Used/ResetsAt are
// filled in so callers can build Retry-After and user-facing messages.
type QuotaError struct {
	Code     string
	Reason   string
	Period   string
	Limit    int64
	Used     int64
	ResetsAt time.Time
}

func (e *QuotaError) Error() string { return e.Reason }

func backendDown() *QuotaError {
	return &QuotaError{
		Code:   QuotaBackendDown,
		Reason: "配额服务暂不可用，请稍后重试",
	}
}

// PeriodBounds returns the [start, end) window for a period in the server's
// local timezone. Month arithmetic uses calendar months so 28/29/30/31 day
// months and DST transitions are handled correctly.
func PeriodBounds(period string, now time.Time) (time.Time, time.Time) {
	y, m, d := now.Date()
	loc := now.Location()
	if period == PeriodMonth {
		start := time.Date(y, m, 1, 0, 0, 0, 0, loc)
		return start, start.AddDate(0, 1, 0)
	}
	start := time.Date(y, m, d, 0, 0, 0, 0, loc)
	return start, start.AddDate(0, 0, 1)
}

type reserveItem struct {
	metric  string
	period  string
	startMs int64
	endMs   int64
	amount  int64
}

// QuotaAdmission is a held reservation that must be committed or released.
// Commit turns the reservation into usage; Release returns it untouched.
// Settlement is idempotent and only marked done after the transaction commits,
// so a transient database failure can be retried without leaking reserved quota.
type QuotaAdmission struct {
	UserID    int64
	SessionID string
	Exempt    bool
	Items     []reserveItem

	mu      sync.Mutex
	closed  bool
	success bool
	// wantSuccess records that at least one byte was delivered. Once set, a
	// later Release is treated as a Commit retry so a successful delivery can
	// never be settled as zero usage.
	wantSuccess bool
}

// quotaLimits carries the per-period limits for one subject. A zero limit means
// that period is not capped.
type quotaLimits struct {
	day   int64
	month int64
}

func (l quotaLimits) forPeriod(period string) int64 {
	if period == PeriodMonth {
		return l.month
	}
	return l.day
}

func pullLimits(u *User) quotaLimits {
	return quotaLimits{day: int64(u.DailyPullLimit), month: int64(u.MonthlyPullLimit)}
}

func egressLimits(u *User) quotaLimits {
	return quotaLimits{day: u.DailyEgressBytes, month: u.MonthlyEgressBytes}
}

// reserveBucketsTx checks and reserves amount in the day and month buckets of a
// metric inside the caller's transaction. The caller commits or rolls back.
func reserveBucketsTx(tx *sql.Tx, subjectKey, metric string, limits quotaLimits, amount int64, now time.Time) (*QuotaAdmission, *QuotaError) {
	if amount <= 0 {
		amount = 1
	}
	adm := &QuotaAdmission{}
	for _, period := range []string{PeriodDay, PeriodMonth} {
		start, end := PeriodBounds(period, now)
		item := reserveItem{
			metric:  metric,
			period:  period,
			startMs: start.UnixMilli(),
			endMs:   end.UnixMilli(),
			amount:  amount,
		}
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO quota_buckets
				(subject_type, subject_key, metric, period, period_start_ms, period_end_ms, used, reserved)
			 VALUES ('user', ?, ?, ?, ?, ?, 0, 0)`,
			subjectKey, metric, period, item.startMs, item.endMs,
		); err != nil {
			return nil, backendDown()
		}
		var used, reserved int64
		if err := tx.QueryRow(
			`SELECT used, reserved FROM quota_buckets
			 WHERE subject_type='user' AND subject_key=? AND metric=? AND period=? AND period_start_ms=?`,
			subjectKey, metric, period, item.startMs,
		).Scan(&used, &reserved); err != nil {
			return nil, backendDown()
		}
		limit := limits.forPeriod(period)
		if limit > 0 && used+reserved+amount > limit {
			code := QuotaDailyPullLimit
			reason := fmt.Sprintf("今日拉取次数已用尽（%d/%d）", used+reserved, limit)
			if metric == MetricEgressBytes {
				code = QuotaTrafficLimit
				reason = fmt.Sprintf("今日流量额度已用尽（%s/%s）", humanBytes(used+reserved), humanBytes(limit))
				if period == PeriodMonth {
					reason = fmt.Sprintf("本月流量额度已用尽（%s/%s）", humanBytes(used+reserved), humanBytes(limit))
				}
			} else if period == PeriodMonth {
				code = QuotaMonthlyPullLimit
				reason = fmt.Sprintf("本月拉取次数已用尽（%d/%d）", used+reserved, limit)
			}
			return nil, &QuotaError{
				Code:     code,
				Reason:   reason,
				Period:   period,
				Limit:    limit,
				Used:     used + reserved,
				ResetsAt: end,
			}
		}
		if _, err := tx.Exec(
			`UPDATE quota_buckets SET reserved = reserved + ?
			 WHERE subject_type='user' AND subject_key=? AND metric=? AND period=? AND period_start_ms=?`,
			amount, subjectKey, metric, period, item.startMs,
		); err != nil {
			return nil, backendDown()
		}
		adm.Items = append(adm.Items, item)
	}
	return adm, nil
}

// reserveBuckets runs reserveBucketsTx in its own transaction.
func reserveBuckets(subjectKey, metric string, limits quotaLimits, amount int64, now time.Time) (*QuotaAdmission, *QuotaError) {
	tx, err := DB.Begin()
	if err != nil {
		return nil, backendDown()
	}
	defer tx.Rollback()
	adm, qerr := reserveBucketsTx(tx, subjectKey, metric, limits, amount, now)
	if qerr != nil {
		return nil, qerr
	}
	if err := tx.Commit(); err != nil {
		return nil, backendDown()
	}
	return adm, nil
}

// settle converts a held reservation into usage and releases the remainder.
// On any error nothing is marked closed, so the caller can retry. When the
// admission is tied to a pull session and nothing was delivered, the session's
// billed flag is cleared so a retry of the same cycle is admitted again.
func (a *QuotaAdmission) settle(committed int64, success bool) error {
	if a == nil || a.Exempt {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	if len(a.Items) == 0 && a.SessionID == "" {
		a.closed = true
		return nil
	}
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, it := range a.Items {
		actual := committed
		if actual > it.amount {
			actual = it.amount
		}
		if actual < 0 {
			actual = 0
		}
		if _, err := tx.Exec(
			`UPDATE quota_buckets
			 SET used = used + ?, reserved = MAX(reserved - ?, 0)
			 WHERE subject_type='user' AND subject_key=? AND metric=? AND period=? AND period_start_ms=?`,
			actual, it.amount, fmt.Sprint(a.UserID), it.metric, it.period, it.startMs,
		); err != nil {
			return err
		}
	}
	if !success && a.SessionID != "" {
		if _, err := tx.Exec(`UPDATE pull_sessions SET billed = 0 WHERE id = ?`, a.SessionID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.closed = true
	a.success = success
	return nil
}

// Settle commits `committed` units of the reservation and releases the rest.
// A zero amount is treated as a release.
func (a *QuotaAdmission) Settle(committed int64) error {
	if committed < 0 {
		committed = 0
	}
	return a.settle(committed, committed > 0)
}

// Commit records the reserved amount as usage. The intent is sticky: if the
// transaction fails now, a later Release retries as a Commit instead of
// discarding a delivery that already happened.
func (a *QuotaAdmission) Commit() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	a.wantSuccess = true
	a.mu.Unlock()
	amount := int64(0)
	if len(a.Items) > 0 {
		amount = a.Items[0].amount
	}
	return a.settle(amount, true)
}

// WantsCommit reports whether a delivery was recorded for this admission (a
// Commit was attempted), so a retry knows to commit rather than release.
func (a *QuotaAdmission) WantsCommit() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.wantSuccess
}

// Release returns the reservation without recording usage, unless a delivery
// was already recorded (see Commit), in which case it retries that commit.
func (a *QuotaAdmission) Release() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	want := a.wantSuccess
	a.mu.Unlock()
	if want {
		return a.Commit()
	}
	return a.settle(0, false)
}

// AdmitPull reserves one pull in the daily and monthly pull buckets. A user with
// quota_exempt skips the caps but usage is still recorded.
func AdmitPull(userID int64) (*QuotaAdmission, *QuotaError) {
	u, err := GetUserByID(userID)
	if err != nil {
		return nil, backendDown()
	}
	limits := pullLimits(u)
	if u.QuotaExempt {
		limits = quotaLimits{}
	}
	adm, qerr := reserveBuckets(fmt.Sprint(userID), MetricPulls, limits, 1, time.Now())
	if qerr != nil {
		return nil, qerr
	}
	adm.UserID = userID
	return adm, nil
}

// AdmitPulls reserves n pulls at once. Either all n are admitted or none are,
// which keeps a batch download from consuming part of its quota on refusal.
func AdmitPulls(userID int64, n int) (*QuotaAdmission, *QuotaError) {
	if n <= 0 {
		return &QuotaAdmission{UserID: userID}, nil
	}
	u, err := GetUserByID(userID)
	if err != nil {
		return nil, backendDown()
	}
	limits := pullLimits(u)
	if u.QuotaExempt {
		limits = quotaLimits{}
	}
	adm, qerr := reserveBuckets(fmt.Sprint(userID), MetricPulls, limits, int64(n), time.Now())
	if qerr != nil {
		return nil, qerr
	}
	adm.UserID = userID
	return adm, nil
}

// AdmitPullForSession claims the billing slot of a pull session and reserves
// one pull in the same transaction. Parallel blobs of the same cycle therefore
// admit only once: the second call sees the session already billed and returns
// alreadyBilled=true without touching the ledger.
func AdmitPullForSession(userID int64, sessionID string) (adm *QuotaAdmission, alreadyBilled bool, qerr *QuotaError) {
	tx, err := DB.Begin()
	if err != nil {
		return nil, false, backendDown()
	}
	defer tx.Rollback()

	if sessionID != "" {
		res, err := tx.Exec(`UPDATE pull_sessions SET billed = 1 WHERE id = ? AND billed = 0`, sessionID)
		if err != nil {
			return nil, false, backendDown()
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil, true, nil
		}
	}

	adm = &QuotaAdmission{UserID: userID, SessionID: sessionID}
	if userID > 0 {
		var daily, monthly int64
		var exempt int
		if err := tx.QueryRow(
			`SELECT COALESCE(daily_pull_limit, 30), COALESCE(monthly_pull_limit, 0), COALESCE(quota_exempt, 0)
			 FROM users WHERE id = ?`, userID,
		).Scan(&daily, &monthly, &exempt); err != nil {
			return nil, false, backendDown()
		}
		limits := quotaLimits{day: daily, month: monthly}
		if exempt == 1 {
			limits = quotaLimits{}
		}
		reserved, qerr := reserveBucketsTx(tx, fmt.Sprint(userID), MetricPulls, limits, 1, time.Now())
		if qerr != nil {
			return nil, false, qerr
		}
		adm.Items = reserved.Items
	}
	if err := tx.Commit(); err != nil {
		return nil, false, backendDown()
	}
	return adm, false, nil
}

// AdmitEgress reserves n bytes of egress quota for a user.
func AdmitEgress(userID int64, n int64) (*QuotaAdmission, *QuotaError) {
	if n <= 0 {
		return &QuotaAdmission{UserID: userID}, nil
	}
	u, err := GetUserByID(userID)
	if err != nil {
		return nil, backendDown()
	}
	limits := egressLimits(u)
	if u.QuotaExempt {
		limits = quotaLimits{}
	}
	adm, qerr := reserveBuckets(fmt.Sprint(userID), MetricEgressBytes, limits, n, time.Now())
	if qerr != nil {
		return nil, qerr
	}
	adm.UserID = userID
	return adm, nil
}

// QuotaWindow is one period's quota state.
type QuotaWindow struct {
	Limit         int64  `json:"limit"`
	Used          int64  `json:"used"`
	Reserved      int64  `json:"reserved"`
	Remaining     *int64 `json:"remaining"`
	ResetsAt      string `json:"resets_at"`
	ResetsAtHuman string `json:"resets_at_human"`
}

func windowFromBucket(limit int64, used, reserved int64, end time.Time) QuotaWindow {
	w := QuotaWindow{
		Limit:         limit,
		Used:          used,
		Reserved:      reserved,
		ResetsAt:      end.UTC().Format(time.RFC3339),
		ResetsAtHuman: end.Local().Format("2006-01-02 15:04"),
	}
	if limit > 0 {
		rem := limit - used - reserved
		if rem < 0 {
			rem = 0
		}
		w.Remaining = &rem
	}
	return w
}

func readBucket(userID int64, metric, period string, now time.Time) (used, reserved int64) {
	start, _ := PeriodBounds(period, now)
	_ = DB.QueryRow(
		`SELECT used, reserved FROM quota_buckets
		 WHERE subject_type='user' AND subject_key=? AND metric=? AND period=? AND period_start_ms=?`,
		fmt.Sprint(userID), metric, period, start.UnixMilli(),
	).Scan(&used, &reserved)
	return
}

// QuotaSnapshot is the full v2 quota view for a user.
type QuotaSnapshot struct {
	SchemaVersion int    `json:"schema_version"`
	Timezone      string `json:"timezone"`
	ServerTime    string `json:"server_time"`
	Account       struct {
		Status    string `json:"status"`
		ExpiresAt string `json:"expires_at,omitempty"`
	} `json:"account"`
	Pulls struct {
		Day   QuotaWindow `json:"day"`
		Month QuotaWindow `json:"month"`
	} `json:"pulls"`
	EgressBytes struct {
		Day   QuotaWindow `json:"day"`
		Month QuotaWindow `json:"month"`
	} `json:"egress_bytes"`
	Concurrency struct {
		Active int `json:"active"`
		Limit  int `json:"limit"`
	} `json:"concurrency"`
	Bandwidth struct {
		NormalBps    int64 `json:"normal_bps"`
		EffectiveBps int64 `json:"effective_bps"`
		Throttled    bool  `json:"throttled"`
	} `json:"bandwidth"`
	PolicyRevision int  `json:"policy_revision"`
	QuotaExempt    bool `json:"quota_exempt"`
}

// GetQuotaSnapshot builds a consistent view of every quota dimension.
func GetQuotaSnapshot(userID int64) (*QuotaSnapshot, error) {
	u, err := GetUserByID(userID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	snap := &QuotaSnapshot{
		SchemaVersion:  2,
		Timezone:       now.Location().String(),
		ServerTime:     now.UTC().Format(time.RFC3339),
		PolicyRevision: u.PolicyRevision,
		QuotaExempt:    u.QuotaExempt,
	}
	snap.Account.Status = u.AccountState(now)
	snap.Account.ExpiresAt = u.ExpiresAt

	for _, period := range []string{PeriodDay, PeriodMonth} {
		_, end := PeriodBounds(period, now)
		used, reserved := readBucket(userID, MetricPulls, period, now)
		w := windowFromBucket(limitFor(pullLimits(u), period), used, reserved, end)
		if period == PeriodDay {
			snap.Pulls.Day = w
		} else {
			snap.Pulls.Month = w
		}
		used, reserved = readBucket(userID, MetricEgressBytes, period, now)
		w = windowFromBucket(limitFor(egressLimits(u), period), used, reserved, end)
		if period == PeriodDay {
			snap.EgressBytes.Day = w
		} else {
			snap.EgressBytes.Month = w
		}
	}
	snap.Concurrency.Active = ActiveTransfers(userID)
	snap.Concurrency.Limit = u.MaxConcurrentTransfers
	snap.Bandwidth.NormalBps = u.EgressBytesPerSecond
	snap.Bandwidth.EffectiveBps = u.EgressBytesPerSecond
	return snap, nil
}

func limitFor(l quotaLimits, period string) int64 {
	if period == PeriodMonth {
		return l.month
	}
	return l.day
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 4; v /= unit {
		exp++
		div *= unit
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}

// ---- in-memory per-user concurrency and request rate limits ----

type concurrencyTracker struct {
	mu     sync.Mutex
	active map[int64]int
}

var transfers = &concurrencyTracker{active: map[int64]int{}}

// AcquireTransfer takes a transfer slot for the user. A limit of 0 means
// unlimited and still tracks the active count for reporting.
func AcquireTransfer(userID int64, limit int) bool {
	if userID <= 0 {
		return true
	}
	transfers.mu.Lock()
	defer transfers.mu.Unlock()
	if limit > 0 && transfers.active[userID] >= limit {
		return false
	}
	transfers.active[userID]++
	return true
}

// ReleaseTransfer frees a previously acquired transfer slot.
func ReleaseTransfer(userID int64) {
	if userID <= 0 {
		return
	}
	transfers.mu.Lock()
	defer transfers.mu.Unlock()
	if transfers.active[userID] > 0 {
		transfers.active[userID]--
	}
	if transfers.active[userID] == 0 {
		delete(transfers.active, userID)
	}
}

// ActiveTransfers reports how many transfers a user currently has in flight.
func ActiveTransfers(userID int64) int {
	transfers.mu.Lock()
	defer transfers.mu.Unlock()
	return transfers.active[userID]
}

type rateBucket struct {
	tokens float64
	last   time.Time
}

type userRateLimiter struct {
	mu      sync.Mutex
	buckets map[int64]*rateBucket
}

var requestRates = &userRateLimiter{buckets: map[int64]*rateBucket{}}

// AllowRequest applies a token bucket per user. rate == 0 disables the limit.
func AllowRequest(userID int64, rate, burst int) bool {
	if userID <= 0 || rate <= 0 {
		return true
	}
	if burst < 1 {
		burst = 1
	}
	now := time.Now()
	requestRates.mu.Lock()
	defer requestRates.mu.Unlock()
	b, ok := requestRates.buckets[userID]
	if !ok {
		b = &rateBucket{tokens: float64(burst), last: now}
		requestRates.buckets[userID] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * float64(rate)
		if b.tokens > float64(burst) {
			b.tokens = float64(burst)
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// ResetUserLimiters clears in-memory limiter state, used by tests.
func ResetUserLimiters() {
	requestRates.mu.Lock()
	requestRates.buckets = map[int64]*rateBucket{}
	requestRates.mu.Unlock()
	transfers.mu.Lock()
	transfers.active = map[int64]int{}
	transfers.mu.Unlock()
}

// ReadQuotaBucket exposes one bucket for tests and diagnostics.
func ReadQuotaBucket(userID int64, metric, period string, now time.Time) (used, reserved int64, err error) {
	start, _ := PeriodBounds(period, now)
	err = DB.QueryRow(
		`SELECT used, reserved FROM quota_buckets
		 WHERE subject_type='user' AND subject_key=? AND metric=? AND period=? AND period_start_ms=?`,
		fmt.Sprint(userID), metric, period, start.UnixMilli(),
	).Scan(&used, &reserved)
	if err == sql.ErrNoRows {
		return 0, 0, nil
	}
	return used, reserved, err
}
