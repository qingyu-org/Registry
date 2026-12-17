package db

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	RoleAdmin = "admin"
	RoleUser  = "user"

	DefaultAdminUsername  = "admin"
	DefaultAdminPassword  = "admin12346"
	SessionTTL            = 12 * time.Hour
	BcryptCost            = 12
	DefaultDailyPullLimit = 30
)

var (
	ErrUserNotFound      = errors.New("user not found")
	ErrInvalidCredential = errors.New("invalid username or password")
	ErrUserExists        = errors.New("username already exists")
	ErrSessionInvalid    = errors.New("session invalid or expired")
)

type User struct {
	ID                     int64  `json:"id"`
	Username               string `json:"username"`
	Role                   string `json:"role"`
	MustChangePassword     bool   `json:"must_change_password"`
	DailyPullLimit         int    `json:"daily_pull_limit"`
	Status                 string `json:"status"`
	DisabledReason         string `json:"disabled_reason,omitempty"`
	ExpiresAt              string `json:"expires_at,omitempty"`
	MonthlyPullLimit       int    `json:"monthly_pull_limit"`
	DailyEgressBytes       int64  `json:"daily_egress_bytes"`
	MonthlyEgressBytes     int64  `json:"monthly_egress_bytes"`
	MaxConcurrentTransfers int    `json:"max_concurrent_transfers"`
	RequestRatePerSecond   int    `json:"request_rate_per_second"`
	RequestBurst           int    `json:"request_burst"`
	EgressBytesPerSecond   int64  `json:"egress_bytes_per_second"`
	RegistryMode           string `json:"registry_mode"`
	ImageMode              string `json:"image_mode"`
	AdminIPMode            string `json:"admin_ip_mode"`
	QuotaExempt            bool   `json:"quota_exempt"`
	PolicyRevision         int    `json:"policy_revision"`
	CreatedAt              string `json:"created_at"`
	UpdatedAt              string `json:"updated_at"`
	LastLoginAt            string `json:"last_login_at,omitempty"`
}

// Account status values. Only "enabled" accounts may use resources.
const (
	StatusEnabled  = "enabled"
	StatusDisabled = "disabled"
)

// IsDisabled reports whether an administrator has suspended the account.
func (u *User) IsDisabled() bool {
	return u.Status == StatusDisabled
}

// IsExpired reports whether the account expiry has passed. An empty expiry means
// the account never expires. Expiry is evaluated per request; no cleanup job is
// required for it to take effect.
func (u *User) IsExpired(now time.Time) bool {
	if u.ExpiresAt == "" {
		return false
	}
	exp, err := ParseTime(u.ExpiresAt)
	if err != nil {
		// An unparseable expiry is treated as expired rather than as "forever".
		return true
	}
	return !now.Before(exp)
}

// AccountState returns "disabled", "expired" or "enabled" for the given time.
func (u *User) AccountState(now time.Time) string {
	if u.IsDisabled() {
		return StatusDisabled
	}
	if u.IsExpired(now) {
		return "expired"
	}
	return StatusEnabled
}

type Session struct {
	ID        string `json:"id"`
	UserID    int64  `json:"user_id"`
	TokenHash string `json:"-"`
	ExpiresAt string `json:"expires_at"`
	CreatedAt string `json:"created_at"`
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

func EnsureDefaultAdmin() error {
	var count int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM users WHERE role = ?`, RoleAdmin).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}

	hash, err := HashPassword(DefaultAdminPassword)
	if err != nil {
		return err
	}
	now := Now()
	res, err := DB.Exec(
		`INSERT INTO users (username, password_hash, role, must_change_password, daily_pull_limit,
			max_concurrent_transfers, request_rate_per_second, request_burst, created_at, updated_at)
		 VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?)`,
		DefaultAdminUsername, hash, RoleAdmin, DefaultDailyPullLimit,
		NewUserMaxConcurrentTransfers, NewUserRequestRatePerSecond, NewUserRequestBurst, now, now,
	)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	_, _ = EnsureUserAccessToken(id)
	return nil
}

func HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func CheckPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func ValidateUsername(username string) error {
	username = strings.TrimSpace(username)
	if username == "" || len(username) < 2 || len(username) > 32 {
		return fmt.Errorf("用户名长度需为 2-32 个字符")
	}
	for _, r := range username {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return fmt.Errorf("用户名仅允许字母、数字、下划线和连字符")
	}
	// block reserved names
	lower := strings.ToLower(username)
	if lower == "admin" || lower == "root" || lower == "system" || lower == "administrator" {
		return fmt.Errorf("该用户名为系统保留")
	}
	return nil
}

func CreateUser(username, password, role string) (*User, error) {
	username = strings.TrimSpace(username)
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if len(password) < 8 || len(password) > 128 {
		return nil, fmt.Errorf("密码长度需为 8-128 位")
	}
	if role != RoleAdmin && role != RoleUser {
		role = RoleUser
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	now := Now()
	res, err := DB.Exec(
		`INSERT INTO users (username, password_hash, role, must_change_password, daily_pull_limit,
			max_concurrent_transfers, request_rate_per_second, request_burst, created_at, updated_at)
		 VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?)`,
		username, hash, role, DefaultDailyPullLimit,
		NewUserMaxConcurrentTransfers, NewUserRequestRatePerSecond, NewUserRequestBurst, now, now,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrUserExists
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	_, _ = EnsureUserAccessToken(id)
	return GetUserByID(id)
}

// userColumns lists every users column scanned by scanUser, in order. The hash
// column is inserted by the two variants below so both stay in sync.
const userColumnsTail = `role, must_change_password, daily_pull_limit,
		COALESCE(status,'enabled'), COALESCE(disabled_reason,''), expires_at,
		COALESCE(monthly_pull_limit,0), COALESCE(daily_egress_bytes,0), COALESCE(monthly_egress_bytes,0),
		COALESCE(max_concurrent_transfers,0), COALESCE(request_rate_per_second,0), COALESCE(request_burst,0),
		COALESCE(egress_bytes_per_second,0), COALESCE(registry_mode,'all_enabled'), COALESCE(image_mode,'any'),
		COALESCE(admin_ip_mode,'any'), COALESCE(quota_exempt,0), COALESCE(policy_revision,1),
		created_at, updated_at, last_login_at`

func scanUser(row interface {
	Scan(dest ...any) error
}, withHash bool) (*User, string, error) {
	u := &User{}
	var lastLogin, expiresAt sql.NullString
	var mustChange int
	var hash string
	var dailyLimit sql.NullInt64
	var quotaExempt int
	var err error

	// daily_pull_limit is read as nullable on purpose: 0 means "unlimited" and
	// must survive a round trip. Only NULL (or a negative legacy value) falls
	// back to the default.
	if withHash {
		err = row.Scan(&u.ID, &u.Username, &hash, &u.Role, &mustChange, &dailyLimit,
			&u.Status, &u.DisabledReason, &expiresAt,
			&u.MonthlyPullLimit, &u.DailyEgressBytes, &u.MonthlyEgressBytes,
			&u.MaxConcurrentTransfers, &u.RequestRatePerSecond, &u.RequestBurst,
			&u.EgressBytesPerSecond, &u.RegistryMode, &u.ImageMode,
			&u.AdminIPMode, &quotaExempt, &u.PolicyRevision,
			&u.CreatedAt, &u.UpdatedAt, &lastLogin)
	} else {
		err = row.Scan(&u.ID, &u.Username, &u.Role, &mustChange, &dailyLimit,
			&u.Status, &u.DisabledReason, &expiresAt,
			&u.MonthlyPullLimit, &u.DailyEgressBytes, &u.MonthlyEgressBytes,
			&u.MaxConcurrentTransfers, &u.RequestRatePerSecond, &u.RequestBurst,
			&u.EgressBytesPerSecond, &u.RegistryMode, &u.ImageMode,
			&u.AdminIPMode, &quotaExempt, &u.PolicyRevision,
			&u.CreatedAt, &u.UpdatedAt, &lastLogin)
	}
	if err != nil {
		return nil, "", err
	}
	u.MustChangePassword = mustChange == 1
	u.DailyPullLimit = normalizePullLimit(dailyLimit)
	u.QuotaExempt = quotaExempt == 1
	if u.Status == "" {
		u.Status = StatusEnabled
	}
	if expiresAt.Valid {
		u.ExpiresAt = expiresAt.String
	}
	if lastLogin.Valid {
		u.LastLoginAt = lastLogin.String
	}
	return u, hash, nil
}

// normalizePullLimit resolves the nullable daily_pull_limit column. 0 is a
// meaningful value (unlimited) and is preserved; NULL and negative legacy
// values fall back to the default.
func normalizePullLimit(v sql.NullInt64) int {
	if !v.Valid || v.Int64 < 0 {
		return DefaultDailyPullLimit
	}
	return int(v.Int64)
}

func GetUserByID(id int64) (*User, error) {
	row := DB.QueryRow(
		`SELECT id, username, `+userColumnsTail+` FROM users WHERE id = ?`, id,
	)
	u, _, err := scanUser(row, false)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

func GetUserByUsername(username string) (*User, string, error) {
	row := DB.QueryRow(
		`SELECT id, username, password_hash, `+userColumnsTail+` FROM users WHERE username = ? COLLATE NOCASE`, username,
	)
	u, hash, err := scanUser(row, true)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrUserNotFound
	}
	if err != nil {
		return nil, "", err
	}
	return u, hash, nil
}

func ListUsers() ([]User, error) {
	rows, err := DB.Query(
		`SELECT id, username, ` + userColumnsTail + ` FROM users ORDER BY id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []User
	for rows.Next() {
		u, _, err := scanUser(rows, false)
		if err != nil {
			return nil, err
		}
		list = append(list, *u)
	}
	return list, rows.Err()
}

func UpdateDailyPullLimit(userID int64, limit int) error {
	if limit < 0 {
		return fmt.Errorf("每日拉取上限不能为负数")
	}
	if limit > 100000 {
		return fmt.Errorf("每日拉取上限过大")
	}
	_, err := DB.Exec(
		`UPDATE users SET daily_pull_limit = ?, policy_revision = policy_revision + 1, updated_at = ? WHERE id = ?`,
		limit, Now(), userID,
	)
	return err
}

func UpdatePassword(userID int64, newPassword string) error {
	if len(newPassword) < 8 {
		return fmt.Errorf("password too short")
	}
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	_, err = DB.Exec(
		`UPDATE users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = ?`,
		hash, Now(), userID,
	)
	return err
}

func UpdateUsername(userID int64, username string) error {
	username = strings.TrimSpace(username)
	if err := ValidateUsername(username); err != nil {
		// allow keeping "admin" for the existing default admin account rename checks
		// ValidateUsername blocks "admin" — only enforce charset/length for rename of non-reserved
		if strings.ToLower(username) == "admin" {
			// permit if this user is already named admin
			var cur string
			if e := DB.QueryRow(`SELECT username FROM users WHERE id = ?`, userID).Scan(&cur); e == nil && strings.EqualFold(cur, "admin") {
				// ok
			} else {
				return err
			}
		} else {
			return err
		}
	}
	var existingID int64
	err := DB.QueryRow(`SELECT id FROM users WHERE username = ? COLLATE NOCASE AND id != ?`, username, userID).Scan(&existingID)
	if err == nil {
		return ErrUserExists
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = DB.Exec(`UPDATE users SET username = ?, updated_at = ? WHERE id = ?`, username, Now(), userID)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return ErrUserExists
		}
		return err
	}
	return nil
}

func UpdateUserRole(userID int64, role string) error {
	if role != RoleAdmin && role != RoleUser {
		return fmt.Errorf("invalid role")
	}
	_, err := DB.Exec(`UPDATE users SET role = ?, updated_at = ? WHERE id = ?`, role, Now(), userID)
	return err
}

func DeleteUser(userID int64) error {
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var role, status string
	var expires sql.NullString
	if err := tx.QueryRow(
		`SELECT role, COALESCE(status,'enabled'), expires_at FROM users WHERE id = ?`, userID,
	).Scan(&role, &status, &expires); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUserNotFound
		}
		return err
	}
	if role == RoleAdmin && status != StatusDisabled {
		active := expires.String == ""
		if !active {
			if exp, perr := ParseTime(expires.String); perr == nil && time.Now().Before(exp) {
				active = true
			}
		}
		if active {
			others, err := CountActiveAdminsTx(tx, userID)
			if err != nil {
				return err
			}
			if others == 0 {
				return ErrLastAdmin
			}
		}
	}
	if _, err := tx.Exec(`DELETE FROM users WHERE id = ?`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

func TouchLastLogin(userID int64) error {
	_, err := DB.Exec(`UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?`, Now(), Now(), userID)
	return err
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func CreateSession(userID int64, ip, userAgent string) (rawToken string, session *Session, err error) {
	rawToken, err = GenerateToken()
	if err != nil {
		return "", nil, err
	}
	id, err := GenerateToken()
	if err != nil {
		return "", nil, err
	}
	now := time.Now().UTC()
	expires := now.Add(SessionTTL)
	s := &Session{
		ID:        id,
		UserID:    userID,
		TokenHash: hashToken(rawToken),
		ExpiresAt: expires.Format(time.RFC3339Nano),
		CreatedAt: now.Format(time.RFC3339Nano),
		IP:        ip,
		UserAgent: truncate(userAgent, 512),
	}
	_, err = DB.Exec(
		`INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at, ip, user_agent)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.UserID, s.TokenHash, s.ExpiresAt, s.CreatedAt, s.IP, s.UserAgent,
	)
	if err != nil {
		return "", nil, err
	}
	return rawToken, s, nil
}

func GetSessionByToken(rawToken string) (*Session, *User, error) {
	if rawToken == "" {
		return nil, nil, ErrSessionInvalid
	}
	tokenHash := hashToken(rawToken)
	s := &Session{}
	err := DB.QueryRow(
		`SELECT id, user_id, token_hash, expires_at, created_at, ip, user_agent
		 FROM sessions WHERE token_hash = ?`, tokenHash,
	).Scan(&s.ID, &s.UserID, &s.TokenHash, &s.ExpiresAt, &s.CreatedAt, &s.IP, &s.UserAgent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrSessionInvalid
	}
	if err != nil {
		return nil, nil, err
	}
	exp, err := ParseTime(s.ExpiresAt)
	if err != nil || time.Now().UTC().After(exp) {
		_ = DeleteSession(s.ID)
		return nil, nil, ErrSessionInvalid
	}
	u, err := GetUserByID(s.UserID)
	if err != nil {
		return nil, nil, ErrSessionInvalid
	}
	return s, u, nil
}

func DeleteSession(id string) error {
	_, err := DB.Exec(`DELETE FROM sessions WHERE id = ?`, id)
	return err
}

func DeleteSessionByToken(rawToken string) error {
	_, err := DB.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hashToken(rawToken))
	return err
}

func DeleteUserSessions(userID int64) error {
	_, err := DB.Exec(`DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

func CleanupExpiredSessions() error {
	_, err := DB.Exec(`DELETE FROM sessions WHERE expires_at < ?`, Now())
	return err
}

func CountRecentLoginFailures(ip string, window time.Duration) (int, error) {
	since := time.Now().UTC().Add(-window).Format(time.RFC3339Nano)
	var n int
	err := DB.QueryRow(
		`SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND success = 0 AND created_at >= ?`,
		ip, since,
	).Scan(&n)
	return n, err
}

func CountRecentLoginFailuresByUsername(username string, window time.Duration) (int, error) {
	since := time.Now().UTC().Add(-window).Format(time.RFC3339Nano)
	var n int
	err := DB.QueryRow(
		`SELECT COUNT(*) FROM login_attempts WHERE username = ? COLLATE NOCASE AND success = 0 AND created_at >= ?`,
		strings.TrimSpace(username), since,
	).Scan(&n)
	return n, err
}

func RecordLoginAttempt(ip, username string, success bool) error {
	ok := 0
	if success {
		ok = 1
	}
	_, err := DB.Exec(
		`INSERT INTO login_attempts (ip, username, success, created_at) VALUES (?, ?, ?, ?)`,
		ip, username, ok, Now(),
	)
	return err
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
