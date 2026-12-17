package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// quotaSchemaVersion is recorded in schema_migrations once the quota/permission
// tables, columns and one-time backfills are applied. The whole upgrade runs in
// a single transaction, so a failure leaves nothing half-applied.
const quotaSchemaVersion = 2

// New-user defaults for the dimensions added by the fine-grained quota design.
// Existing accounts are upgraded to 0 (unlimited) so an upgrade never starts
// throttling workloads that were allowed before.
const (
	NewUserMaxConcurrentTransfers = 6
	NewUserRequestRatePerSecond   = 5
	NewUserRequestBurst           = 20
)

// quotaUserColumns are the per-user quota and permission columns added by the
// fine-grained quota design. Every column carries a default that reproduces the
// behaviour of the previous release, so an upgraded database keeps working
// without an explicit backfill.
var quotaUserColumns = []struct {
	name string
	ddl  string
}{
	{"status", `ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'enabled'`},
	{"disabled_reason", `ALTER TABLE users ADD COLUMN disabled_reason TEXT NOT NULL DEFAULT ''`},
	{"expires_at", `ALTER TABLE users ADD COLUMN expires_at TEXT`},
	{"monthly_pull_limit", `ALTER TABLE users ADD COLUMN monthly_pull_limit INTEGER NOT NULL DEFAULT 0`},
	{"daily_egress_bytes", `ALTER TABLE users ADD COLUMN daily_egress_bytes INTEGER NOT NULL DEFAULT 0`},
	{"monthly_egress_bytes", `ALTER TABLE users ADD COLUMN monthly_egress_bytes INTEGER NOT NULL DEFAULT 0`},
	// Legacy accounts keep unlimited concurrency / request rate; new accounts
	// receive NewUser* defaults from CreateUser.
	{"max_concurrent_transfers", `ALTER TABLE users ADD COLUMN max_concurrent_transfers INTEGER NOT NULL DEFAULT 0`},
	{"request_rate_per_second", `ALTER TABLE users ADD COLUMN request_rate_per_second INTEGER NOT NULL DEFAULT 0`},
	{"request_burst", `ALTER TABLE users ADD COLUMN request_burst INTEGER NOT NULL DEFAULT 0`},
	{"egress_bytes_per_second", `ALTER TABLE users ADD COLUMN egress_bytes_per_second INTEGER NOT NULL DEFAULT 0`},
	{"registry_mode", `ALTER TABLE users ADD COLUMN registry_mode TEXT NOT NULL DEFAULT 'all_enabled'`},
	{"image_mode", `ALTER TABLE users ADD COLUMN image_mode TEXT NOT NULL DEFAULT 'any'`},
	{"admin_ip_mode", `ALTER TABLE users ADD COLUMN admin_ip_mode TEXT NOT NULL DEFAULT 'any'`},
	{"quota_exempt", `ALTER TABLE users ADD COLUMN quota_exempt INTEGER NOT NULL DEFAULT 0`},
	{"policy_revision", `ALTER TABLE users ADD COLUMN policy_revision INTEGER NOT NULL DEFAULT 1`},
}

func migrateQuota() error {
	if hasMigration(quotaSchemaVersion) {
		return nil
	}
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	schema := `
CREATE TABLE IF NOT EXISTS user_registry_grants (
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	domain TEXT NOT NULL,
	PRIMARY KEY (user_id, domain)
);

CREATE TABLE IF NOT EXISTS user_image_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	effect TEXT NOT NULL CHECK(effect IN ('allow','deny')),
	registry TEXT NOT NULL DEFAULT '',
	pattern TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_image_rules_user ON user_image_rules(user_id);

CREATE TABLE IF NOT EXISTS admin_user_ip_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	cidr TEXT NOT NULL,
	created_at TEXT NOT NULL,
	UNIQUE(user_id, cidr)
);

CREATE TABLE IF NOT EXISTS quota_buckets (
	subject_type TEXT NOT NULL,
	subject_key TEXT NOT NULL,
	metric TEXT NOT NULL,
	period TEXT NOT NULL,
	period_start_ms INTEGER NOT NULL,
	period_end_ms INTEGER NOT NULL,
	used INTEGER NOT NULL DEFAULT 0,
	reserved INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (subject_type, subject_key, metric, period, period_start_ms)
);

CREATE TABLE IF NOT EXISTS audit_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	actor_user_id INTEGER,
	subject_user_id INTEGER,
	action TEXT NOT NULL,
	outcome TEXT NOT NULL DEFAULT 'ok',
	reason TEXT NOT NULL DEFAULT '',
	before_json TEXT NOT NULL DEFAULT '',
	after_json TEXT NOT NULL DEFAULT '',
	client_ip TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_events_subject ON audit_events(subject_user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_events_actor ON audit_events(actor_user_id, created_at);

CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	applied_at TEXT NOT NULL
);
`
	if _, err := tx.Exec(schema); err != nil {
		return fmt.Errorf("migrate quota tables: %w", err)
	}

	ucols, err := tableColumnsTx(tx, "users")
	if err != nil {
		return err
	}
	for _, col := range quotaUserColumns {
		if ucols[col.name] {
			continue
		}
		if _, err := tx.Exec(col.ddl); err != nil {
			return fmt.Errorf("add users.%s: %w", col.name, err)
		}
	}

	tcols, err := tableColumnsTx(tx, "user_access_tokens")
	if err != nil {
		return err
	}
	if !tcols["expires_at"] {
		if _, err := tx.Exec(`ALTER TABLE user_access_tokens ADD COLUMN expires_at TEXT`); err != nil {
			return fmt.Errorf("add user_access_tokens.expires_at: %w", err)
		}
	}

	pcols, err := tableColumnsTx(tx, "pull_sessions")
	if err != nil {
		return err
	}
	if !pcols["billed"] {
		if _, err := tx.Exec(`ALTER TABLE pull_sessions ADD COLUMN billed INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("add pull_sessions.billed: %w", err)
		}
	}

	if err := backfillQuotaUsageTx(tx); err != nil {
		return fmt.Errorf("backfill quota usage: %w", err)
	}

	if _, err := tx.Exec(
		`INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
		quotaSchemaVersion, Now(),
	); err != nil {
		return err
	}
	return tx.Commit()
}

// backfillQuotaUsageTx imports the pulls already consumed in the current day and
// month into the quota ledger so an upgrade does not hand users a fresh budget.
// It runs once, inside the migration transaction.
func backfillQuotaUsageTx(tx *sql.Tx) error {
	now := time.Now()
	for _, period := range []string{PeriodDay, PeriodMonth} {
		start, end := PeriodBounds(period, now)
		// started_at is stored as RFC3339 with an optional fractional part, so
		// compare only the fixed-width "YYYY-MM-DDTHH:MM:SS" prefix.
		bound := start.UTC().Format("2006-01-02T15:04:05")
		rows, err := tx.Query(
			`SELECT user_id, COUNT(*) FROM pull_sessions
			 WHERE user_id IS NOT NULL AND layer_count > 0 AND substr(started_at,1,19) >= ?
			 GROUP BY user_id`, bound,
		)
		if err != nil {
			return err
		}
		type row struct {
			userID int64
			count  int64
		}
		var list []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.userID, &r.count); err != nil {
				rows.Close()
				return err
			}
			list = append(list, r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, r := range list {
			if _, err := tx.Exec(
				`INSERT INTO quota_buckets
					(subject_type, subject_key, metric, period, period_start_ms, period_end_ms, used, reserved)
				 VALUES ('user', ?, ?, ?, ?, ?, ?, 0)
				 ON CONFLICT(subject_type, subject_key, metric, period, period_start_ms)
				 DO UPDATE SET used = MAX(used, excluded.used)`,
				fmt.Sprint(r.userID), MetricPulls, period, start.UnixMilli(), end.UnixMilli(), r.count,
			); err != nil {
				return err
			}
		}
	}
	return nil
}

// tableColumnsTx lists a table's columns using an open transaction.
func tableColumnsTx(tx *sql.Tx, table string) (map[string]bool, error) {
	rows, err := tx.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		out[strings.ToLower(name)] = true
	}
	return out, rows.Err()
}

func recordMigration(version int) error {
	_, err := DB.Exec(
		`INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
		version, Now(),
	)
	return err
}

func hasMigration(version int) bool {
	var n int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&n); err != nil {
		return false
	}
	return n > 0
}

// sqliteBusyErr reports whether err is a SQLite lock/IO failure that must not be
// silently treated as "allowed" when enforcing a quota.
func sqliteBusyErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "busy") ||
		strings.Contains(msg, "locked") ||
		strings.Contains(msg, "readonly") ||
		strings.Contains(msg, "read-only") ||
		strings.Contains(msg, "disk") ||
		strings.Contains(msg, "io err") ||
		strings.Contains(msg, "database is closed") ||
		strings.Contains(msg, sql.ErrTxDone.Error())
}
