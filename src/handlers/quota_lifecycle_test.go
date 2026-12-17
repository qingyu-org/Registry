package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"hubproxy/config"
	"hubproxy/db"
)

var quotaLifecycleUserCounter int

func lifecycleUser(t *testing.T, limit int) *db.User {
	t.Helper()
	gin.SetMode(gin.TestMode)
	if err := db.Init(":memory:"); err != nil {
		t.Fatalf("init db: %v", err)
	}
	if err := db.SeedFromConfig(&config.AppConfig{}); err != nil {
		t.Fatalf("seed runtime: %v", err)
	}
	now := db.Now()
	quotaLifecycleUserCounter++
	username := fmt.Sprintf("lifecycle-%d", quotaLifecycleUserCounter)
	res, err := db.DB.Exec(
		`INSERT INTO users (username, password_hash, role, daily_pull_limit, created_at, updated_at)
		 VALUES (?, 'h', 'user', ?, ?, ?)`, username, limit, now, now,
	)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	id, _ := res.LastInsertId()
	u, err := db.GetUserByID(id)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	return u
}

func lifecycleContext(u *db.User, path string) (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, path, nil)
	c.Request.RemoteAddr = "192.0.2.222:1234"
	if u != nil {
		c.Set(ctxAccessUserID, u.ID)
	}
	return c, w
}

func lifecycleReadOnly(t *testing.T, on bool) {
	t.Helper()
	stmt := "PRAGMA query_only=OFF"
	if on {
		stmt = "PRAGMA query_only=ON"
	}
	if _, err := db.DB.Exec(stmt); err != nil {
		t.Fatalf("query_only: %v", err)
	}
}

// 匿名 blob 成功交付也要把共享次数预占标记为成功，不能按零用量释放。
func TestAnonymousSuccessfulBlobCommitsPull(t *testing.T) {
	lifecycleUser(t, 10)
	c, _ := lifecycleContext(nil, "/v2/library/anon-life/blobs/sha256:a")
	sess, qerr := trackDockerPull(c, "library/anon-life", "docker.io", "digest", "blobs", "sha256:a")
	if qerr != nil {
		t.Fatal(qerr)
	}
	if _, err := c.Writer.Write([]byte("blob")); err != nil {
		t.Fatal(err)
	}
	recordPullBytes(c, "blob", "sha256:a", 4, http.StatusOK)
	finalizePullAdmission(c)

	var billed int
	if err := db.DB.QueryRow(`SELECT billed FROM pull_sessions WHERE id = ?`, sess.ID).Scan(&billed); err != nil {
		t.Fatalf("read session: %v", err)
	}
	if billed != 1 {
		t.Fatalf("successful anonymous blob left billed=%d, want 1", billed)
	}
}

// 共享预占释放失败后入队；接管请求已 attach 时后台重试不得抢先 Release，
// 接管请求成功交付后必须提交次数。
func TestTakeoverAfterFailedSharedReleaseCommits(t *testing.T) {
	u := lifecycleUser(t, 10)
	drainSettlements()
	t.Cleanup(func() { lifecycleReadOnly(t, false); drainSettlements() })

	a, _ := lifecycleContext(u, "/v2/library/takeover/blobs/sha256:a")
	sess, qerr := trackDockerPull(a, "library/takeover", "docker.io", "digest", "blobs", "sha256:a")
	if qerr != nil {
		t.Fatal(qerr)
	}
	lifecycleReadOnly(t, true)
	finalizePullAdmission(a)
	lifecycleReadOnly(t, false)

	b, _ := lifecycleContext(u, "/v2/library/takeover/blobs/sha256:b")
	done := beginEgressMetering(b, u.ID)
	defer done()
	following, qerr := trackDockerPull(b, "library/takeover", "docker.io", "digest", "blobs", "sha256:b")
	if qerr != nil {
		t.Fatalf("takeover refused: %v", qerr)
	}
	if following.ID != sess.ID {
		t.Fatalf("takeover opened a new session: %s vs %s", following.ID, sess.ID)
	}
	// The queued retry must not release the reservation while b is attached.
	drainSettlements()
	if n, err := b.Writer.Write([]byte("blob")); n != 4 || err != nil {
		t.Fatalf("write n=%d err=%v", n, err)
	}
	recordPullBytes(b, "blob", "sha256:b", 4, http.StatusOK)
	finalizePullAdmission(b)

	used, reserved, err := db.ReadQuotaBucket(u.ID, db.MetricPulls, db.PeriodDay, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if used != 1 || reserved != 0 {
		t.Fatalf("takeover lost billing: used=%d reserved=%d", used, reserved)
	}
	var billed int
	if err := db.DB.QueryRow(`SELECT billed FROM pull_sessions WHERE id = ?`, sess.ID).Scan(&billed); err != nil {
		t.Fatal(err)
	}
	if billed != 1 {
		t.Fatalf("billed = %d, want 1", billed)
	}
}
