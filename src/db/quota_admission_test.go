package db

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// Parallel blobs of the same pull cycle must share one admission.
func TestAdmitPullForSessionIsShared(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "sessionadmit", 1)
	now := Now()
	if _, err := DB.Exec(
		`INSERT INTO pull_sessions (id, client_ip, image_name, registry, tag, category, started_at, last_seen_at, status, user_id)
		 VALUES ('sess-1', '10.0.0.1', 'library/nginx', 'docker.io', 'latest', 'library', ?, ?, 'active', ?)`,
		now, now, id,
	); err != nil {
		t.Fatalf("insert session: %v", err)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	admitted := 0
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			adm, already, qerr := AdmitPullForSession(id, "sess-1")
			if qerr != nil {
				return
			}
			if already {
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
		t.Fatalf("admitted = %d, want exactly 1 for a single pull cycle", admitted)
	}
	used, reserved, err := ReadQuotaBucket(id, MetricPulls, PeriodDay, time.Now())
	if err != nil {
		t.Fatalf("read bucket: %v", err)
	}
	if used != 1 || reserved != 0 {
		t.Fatalf("used=%d reserved=%d, want 1/0", used, reserved)
	}
}

// Releasing an admission must clear the cycle's billed flag so a retry is
// admitted again.
func TestReleasedSessionAdmissionCanBeRetried(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "sessionretry", 1)
	now := Now()
	if _, err := DB.Exec(
		`INSERT INTO pull_sessions (id, client_ip, image_name, registry, tag, category, started_at, last_seen_at, status, user_id)
		 VALUES ('sess-2', '10.0.0.2', 'library/nginx', 'docker.io', 'latest', 'library', ?, ?, 'active', ?)`,
		now, now, id,
	); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	adm, already, qerr := AdmitPullForSession(id, "sess-2")
	if qerr != nil || already {
		t.Fatalf("first admission failed: already=%v qerr=%v", already, qerr)
	}
	if err := adm.Release(); err != nil {
		t.Fatalf("release: %v", err)
	}
	adm2, already2, qerr2 := AdmitPullForSession(id, "sess-2")
	if qerr2 != nil || already2 {
		t.Fatalf("retry after release should be admitted: already=%v qerr=%v", already2, qerr2)
	}
	_ = adm2.Commit()
	used, _, _ := ReadQuotaBucket(id, MetricPulls, PeriodDay, time.Now())
	if used != 1 {
		t.Fatalf("used = %d, want 1", used)
	}
}

func TestAdmitPullsIsAllOrNothing(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "batch", 1)
	if _, qerr := AdmitPulls(id, 2); qerr == nil {
		t.Fatal("batch of 2 admitted with a daily limit of 1")
	}
	used, reserved, err := ReadQuotaBucket(id, MetricPulls, PeriodDay, time.Now())
	if err != nil {
		t.Fatalf("read bucket: %v", err)
	}
	if used != 0 || reserved != 0 {
		t.Fatalf("rejected batch consumed quota: used=%d reserved=%d", used, reserved)
	}
}

// Concurrent first requests of the same pull cycle must share one session.
func TestFindOrCreatePullSessionIsSerialized(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "cyclelock", 100)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, err := FindOrCreatePullSession("10.0.0.5", "library/race", "docker.io", "digest", "blobs", id)
			if err != nil {
				t.Errorf("find or create: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	var count int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM pull_sessions WHERE user_id = ? AND image_name = 'library/race'`, id).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Fatalf("concurrent cycle created %d sessions, want 1", count)
	}
}

// Once a commit is attempted, a later release must retry the commit instead of
// discarding the delivery.
func TestCommitIntentIsStickyAcrossFailedSettlement(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "stickycommit", 5)
	adm, qerr := AdmitPull(id)
	if qerr != nil {
		t.Fatalf("admit: %v", qerr)
	}
	if _, err := DB.Exec(`PRAGMA query_only = ON`); err != nil {
		t.Fatalf("query_only on: %v", err)
	}
	if err := adm.Commit(); err == nil {
		t.Fatal("commit succeeded while read-only")
	}
	if _, err := DB.Exec(`PRAGMA query_only = OFF`); err != nil {
		t.Fatalf("query_only off: %v", err)
	}
	// The request finalser calls Release; it must retry the commit.
	if err := adm.Release(); err != nil {
		t.Fatalf("release after failed commit: %v", err)
	}
	used, reserved, err := ReadQuotaBucket(id, MetricPulls, PeriodDay, time.Now())
	if err != nil {
		t.Fatalf("read bucket: %v", err)
	}
	if used != 1 || reserved != 0 {
		t.Fatalf("used=%d reserved=%d, want 1/0", used, reserved)
	}
}

// A settlement failure must stay retryable instead of leaking reserved quota.
func TestSettlementFailureStaysRetryable(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "settle", 5)
	adm, qerr := AdmitPull(id)
	if qerr != nil {
		t.Fatalf("admit: %v", qerr)
	}
	if _, err := DB.Exec(`PRAGMA query_only = ON`); err != nil {
		t.Fatalf("query_only: %v", err)
	}
	if err := adm.Release(); err == nil {
		t.Fatal("release succeeded while the database was read-only")
	}
	if _, err := DB.Exec(`PRAGMA query_only = OFF`); err != nil {
		t.Fatalf("query_only off: %v", err)
	}
	if err := adm.Release(); err != nil {
		t.Fatalf("release retry: %v", err)
	}
	used, reserved, err := ReadQuotaBucket(id, MetricPulls, PeriodDay, time.Now())
	if err != nil {
		t.Fatalf("read bucket: %v", err)
	}
	if used != 0 || reserved != 0 {
		t.Fatalf("used=%d reserved=%d, want 0/0", used, reserved)
	}
}

// Legacy accounts must keep unlimited concurrency / request rate after the
// upgrade; new accounts get the documented defaults.
func TestMigrationKeepsLegacyUnlimitedAndNewUserDefaults(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// Simulate a pre-upgrade user: reset the new columns to the column default
	// and drop the migration marker so the upgrade path is exercised again.
	now := Now()
	res, err := DB.Exec(
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('olduser', 'h', 'user', ?, ?)`,
		now, now,
	)
	if err != nil {
		t.Fatalf("insert legacy user: %v", err)
	}
	legacyID, _ := res.LastInsertId()
	if _, err := DB.Exec(
		`UPDATE users SET max_concurrent_transfers = 0, request_rate_per_second = 0, request_burst = 0 WHERE id = ?`, legacyID,
	); err != nil {
		t.Fatalf("reset legacy columns: %v", err)
	}
	if _, err := DB.Exec(`DELETE FROM schema_migrations WHERE version = ?`, quotaSchemaVersion); err != nil {
		t.Fatalf("drop migration marker: %v", err)
	}
	if err := migrate(); err != nil {
		t.Fatalf("re-migrate: %v", err)
	}
	legacy, err := GetUserByID(legacyID)
	if err != nil {
		t.Fatalf("get legacy user: %v", err)
	}
	if legacy.MaxConcurrentTransfers != 0 || legacy.RequestRatePerSecond != 0 || legacy.RequestBurst != 0 {
		t.Fatalf("legacy user got new limits: %+v", legacy)
	}

	fresh, err := CreateUser("newuser", "password123", RoleUser)
	if err != nil {
		t.Fatalf("create new user: %v", err)
	}
	if fresh.MaxConcurrentTransfers != NewUserMaxConcurrentTransfers ||
		fresh.RequestRatePerSecond != NewUserRequestRatePerSecond ||
		fresh.RequestBurst != NewUserRequestBurst {
		t.Fatalf("new user defaults wrong: %+v", fresh)
	}
}

// Today's consumed pulls must be imported into the ledger on upgrade, once.
func TestMigrationBackfillsTodaysUsageOnce(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "backfill", 5)
	now := Now()
	for i, sid := range []string{"b1", "b2", "b3"} {
		if _, err := DB.Exec(
			`INSERT INTO pull_sessions (id, client_ip, image_name, registry, tag, category, started_at, last_seen_at, status, layer_count, user_id)
			 VALUES (?, '10.0.0.9', 'library/nginx', 'docker.io', 'latest', 'library', ?, ?, 'completed', 1, ?)`,
			sid, now, now, id,
		); err != nil {
			t.Fatalf("insert session %d: %v", i, err)
		}
	}
	if _, err := DB.Exec(`DELETE FROM quota_buckets`); err != nil {
		t.Fatalf("clear buckets: %v", err)
	}
	if _, err := DB.Exec(`DELETE FROM schema_migrations WHERE version = ?`, quotaSchemaVersion); err != nil {
		t.Fatalf("drop migration marker: %v", err)
	}
	if err := migrate(); err != nil {
		t.Fatalf("re-migrate: %v", err)
	}
	used, _, err := ReadQuotaBucket(id, MetricPulls, PeriodDay, time.Now())
	if err != nil {
		t.Fatalf("read bucket: %v", err)
	}
	if used != 3 {
		t.Fatalf("backfilled used = %d, want 3", used)
	}
	// Re-running must not accumulate.
	if _, err := DB.Exec(`DELETE FROM schema_migrations WHERE version = ?`, quotaSchemaVersion); err != nil {
		t.Fatalf("drop migration marker: %v", err)
	}
	if err := migrate(); err != nil {
		t.Fatalf("second re-migrate: %v", err)
	}
	used, _, _ = ReadQuotaBucket(id, MetricPulls, PeriodDay, time.Now())
	if used != 3 {
		t.Fatalf("re-migration accumulated usage: %d", used)
	}
}

// Expiry with a positive offset must still be treated as an absolute instant.
func TestCountActiveAdminsHandlesOffsetExpiry(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	a1, err := CreateUser("adm-one", "password123", RoleAdmin)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	a2, err := CreateUser("adm-two", "password123", RoleAdmin)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	// One hour in the past, expressed with a +14:00 offset.
	past := time.Now().Add(-time.Hour).In(time.FixedZone("plus14", 14*3600)).Format(time.RFC3339)
	if _, err := DB.Exec(`UPDATE users SET expires_at = ? WHERE id = ?`, past, a2.ID); err != nil {
		t.Fatalf("set offset expiry: %v", err)
	}
	n, err := CountActiveAdmins(a1.ID)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Fatalf("expired admin with offset counted as active: %d", n)
	}
}

// 会话互斥锁表必须随请求结束回收，不能随历史主体数无限增长。
func TestPullCycleLocksAreReclaimed(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	before := 0
	pullCycleLocks.Range(func(_, _ any) bool { before++; return true })
	for i := 0; i < 64; i++ {
		sess, _, err := FindOrCreatePullSession("192.0.2.200", fmt.Sprintf("library/lock-%d", i), "docker.io", "latest", "manifest", 0)
		if err != nil {
			t.Fatalf("find or create %d: %v", i, err)
		}
		if err := CompletePullSession(sess.ID, "completed"); err != nil {
			t.Fatalf("complete: %v", err)
		}
	}
	after := 0
	pullCycleLocks.Range(func(_, _ any) bool { after++; return true })
	if after > before {
		t.Fatalf("completed requests retained %d subject lock entries", after-before)
	}
}
