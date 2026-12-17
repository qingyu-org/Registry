package db

import (
	"sync"
	"testing"
	"time"
)

func createTestUser(t *testing.T, username string, dailyLimit int) int64 {
	t.Helper()
	u, err := CreateUser(username, "password123", RoleUser)
	if err != nil {
		t.Fatalf("create user %s: %v", username, err)
	}
	if err := UpdateDailyPullLimit(u.ID, dailyLimit); err != nil {
		t.Fatalf("set daily limit: %v", err)
	}
	return u.ID
}

// 0 曾经在写入时被接受、读取时又被改回 30，导致"不限制"无法表达。
func TestZeroDailyPullLimitMeansUnlimited(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "zero", 0)

	u, err := GetUserByID(id)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if u.DailyPullLimit != 0 {
		t.Fatalf("daily_pull_limit = %d, want 0 (unlimited)", u.DailyPullLimit)
	}
	// Unlimited must admit far more than the old default of 30.
	for i := 0; i < 40; i++ {
		adm, qerr := AdmitPull(id)
		if qerr != nil {
			t.Fatalf("admission %d refused for unlimited user: %v", i, qerr)
		}
		if err := adm.Commit(); err != nil {
			t.Fatalf("commit: %v", err)
		}
	}
	used, _, err := ReadQuotaBucket(id, MetricPulls, PeriodDay, time.Now())
	if err != nil {
		t.Fatalf("read bucket: %v", err)
	}
	if used != 40 {
		t.Fatalf("used = %d, want 40", used)
	}
}

func TestNegativeDailyPullLimitFallsBackToDefault(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := Now()
	res, err := DB.Exec(
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('legacy', 'h', 'user', ?, ?)`,
		now, now,
	)
	if err != nil {
		t.Fatalf("insert legacy user: %v", err)
	}
	id, _ := res.LastInsertId()
	if _, err := DB.Exec(`UPDATE users SET daily_pull_limit = -1 WHERE id = ?`, id); err != nil {
		t.Fatalf("negative limit: %v", err)
	}
	u, err := GetUserByID(id)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if u.DailyPullLimit != DefaultDailyPullLimit {
		t.Fatalf("daily_pull_limit = %d, want default %d", u.DailyPullLimit, DefaultDailyPullLimit)
	}
}

func TestAdmitPullRespectsDailyAndMonthlyLimits(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "limited", 2)

	for i := 0; i < 2; i++ {
		adm, qerr := AdmitPull(id)
		if qerr != nil {
			t.Fatalf("admission %d refused: %v", i, qerr)
		}
		if err := adm.Commit(); err != nil {
			t.Fatalf("commit: %v", err)
		}
	}
	_, qerr := AdmitPull(id)
	if qerr == nil {
		t.Fatal("third admission was allowed despite a daily limit of 2")
	}
	if qerr.Code != QuotaDailyPullLimit {
		t.Fatalf("code = %q, want %q", qerr.Code, QuotaDailyPullLimit)
	}

	// Raising the monthly cap below the daily cap must also be enforced.
	if err := UpdateUserPolicy(id, UserPolicyPatch{
		DailyPullLimit:   intPtr(10),
		MonthlyPullLimit: intPtr(3),
	}); err != nil {
		t.Fatalf("update policy: %v", err)
	}
	adm, qerr := AdmitPull(id)
	if qerr != nil {
		t.Fatalf("admission within limits refused: %v", qerr)
	}
	_ = adm.Commit()
	if _, qerr := AdmitPull(id); qerr == nil || qerr.Code != QuotaMonthlyPullLimit {
		t.Fatalf("expected monthly limit error, got %v", qerr)
	}
}

func TestReleasedAdmissionDoesNotConsumeQuota(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "release", 1)

	adm, qerr := AdmitPull(id)
	if qerr != nil {
		t.Fatalf("admission refused: %v", qerr)
	}
	// While held, the reservation blocks a second admission.
	if _, qerr := AdmitPull(id); qerr == nil {
		t.Fatal("reservation did not block a concurrent admission")
	}
	if err := adm.Release(); err != nil {
		t.Fatalf("release: %v", err)
	}
	used, reserved, err := ReadQuotaBucket(id, MetricPulls, PeriodDay, time.Now())
	if err != nil {
		t.Fatalf("read bucket: %v", err)
	}
	if used != 0 || reserved != 0 {
		t.Fatalf("used=%d reserved=%d, want 0/0 after release", used, reserved)
	}
	adm2, qerr := AdmitPull(id)
	if qerr != nil {
		t.Fatalf("admission after release refused: %v", qerr)
	}
	_ = adm2.Commit()
}

func TestConcurrentAdmissionsNeverExceedLimit(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "race", 1)

	var wg sync.WaitGroup
	var mu sync.Mutex
	admitted := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			adm, qerr := AdmitPull(id)
			if qerr != nil {
				return
			}
			mu.Lock()
			admitted++
			mu.Unlock()
			_ = adm.Commit()
		}()
	}
	wg.Wait()

	if admitted != 1 {
		t.Fatalf("admitted = %d, want exactly 1", admitted)
	}
	used, _, err := ReadQuotaBucket(id, MetricPulls, PeriodDay, time.Now())
	if err != nil {
		t.Fatalf("read bucket: %v", err)
	}
	if used != 1 {
		t.Fatalf("used = %d, want 1", used)
	}
}

func TestEgressQuotaLimitsAndSettlesActualBytes(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "egress", 0)
	if err := UpdateUserPolicy(id, UserPolicyPatch{DailyEgressBytes: int64Ptr(1000)}); err != nil {
		t.Fatalf("update policy: %v", err)
	}

	adm, qerr := AdmitEgress(id, 600)
	if qerr != nil {
		t.Fatalf("first egress admission refused: %v", qerr)
	}
	if err := adm.Settle(400); err != nil {
		t.Fatalf("settle: %v", err)
	}
	used, reserved, err := ReadQuotaBucket(id, MetricEgressBytes, PeriodDay, time.Now())
	if err != nil {
		t.Fatalf("read bucket: %v", err)
	}
	if used != 400 || reserved != 0 {
		t.Fatalf("used=%d reserved=%d, want 400/0", used, reserved)
	}
	if _, qerr := AdmitEgress(id, 700); qerr == nil {
		t.Fatal("egress admission over the limit was allowed")
	}
}

func TestQuotaExemptStillRecordsUsage(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "exempt", 1)
	if err := UpdateUserPolicy(id, UserPolicyPatch{QuotaExempt: boolPtr(true)}); err != nil {
		t.Fatalf("update policy: %v", err)
	}
	for i := 0; i < 3; i++ {
		adm, qerr := AdmitPull(id)
		if qerr != nil {
			t.Fatalf("exempt admission refused: %v", qerr)
		}
		_ = adm.Commit()
	}
	used, _, err := ReadQuotaBucket(id, MetricPulls, PeriodDay, time.Now())
	if err != nil {
		t.Fatalf("read bucket: %v", err)
	}
	if used != 3 {
		t.Fatalf("used = %d, want 3", used)
	}
}

func TestPeriodBoundsUseCalendarArithmetic(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	now := time.Date(2026, 1, 31, 23, 30, 0, 0, loc)
	start, end := PeriodBounds(PeriodDay, now)
	if start.Day() != 31 || start.Hour() != 0 || start.Minute() != 0 {
		t.Fatalf("day start = %v", start)
	}
	if !end.Equal(start.AddDate(0, 0, 1)) || end.Day() != 1 || end.Month() != time.February {
		t.Fatalf("day end = %v", end)
	}
	mStart, mEnd := PeriodBounds(PeriodMonth, now)
	if mStart.Month() != time.January || mStart.Day() != 1 {
		t.Fatalf("month start = %v", mStart)
	}
	if mEnd.Month() != time.February || mEnd.Day() != 1 {
		t.Fatalf("month end = %v", mEnd)
	}
}

func TestQuotaSnapshotReportsUnlimitedRemaining(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "snapshot", 0)
	snap, err := GetQuotaSnapshot(id)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snap.Pulls.Day.Limit != 0 {
		t.Fatalf("day limit = %d, want 0", snap.Pulls.Day.Limit)
	}
	if snap.Pulls.Day.Remaining != nil {
		t.Fatalf("unlimited remaining should be nil, got %d", *snap.Pulls.Day.Remaining)
	}
}

func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }
func boolPtr(v bool) *bool    { return &v }
func strPtr(v string) *string { return &v }
