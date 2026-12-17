package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Access modes shared by the registry, image and IP permission layers.
const (
	ModeAny       = "any"
	ModeAll       = "all_enabled"
	ModeAllowlist = "allowlist"
	ModeRules     = "rules"
	ModeDenyAll   = "deny_all"
)

const (
	EffectAllow = "allow"
	EffectDeny  = "deny"
)

// MaxImageRules caps how many image rules one user may hold.
const MaxImageRules = 100

// ImageRule restricts which repositories a user may pull from a registry.
// Registry "" applies to every authorised registry.
type ImageRule struct {
	ID       int64  `json:"id,omitempty"`
	Effect   string `json:"effect"`
	Registry string `json:"registry"`
	Pattern  string `json:"pattern"`
}

// AccessDecision is the outcome of a permission check. Reason is a stable
// machine-readable code; Detail is a human readable explanation.
type AccessDecision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

func allow() AccessDecision { return AccessDecision{Allowed: true} }

func deny(reason, detail string) AccessDecision {
	return AccessDecision{Allowed: false, Reason: reason, Detail: detail}
}

// NormalizeRegistryDomain folds the aliases Docker uses for Docker Hub into one
// canonical domain so grants and rules cannot be bypassed with a synonym.
func NormalizeRegistryDomain(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "docker.io"
	}
	// Strip default ports only; a non-standard port identifies a different host.
	if host, port, err := net.SplitHostPort(d); err == nil {
		if port == "443" || port == "80" {
			d = host
		}
	}
	switch d {
	case "docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com", "hub.docker.com":
		return "docker.io"
	}
	return d
}

// NormalizeRepository canonicalises a repository path: lowercase, no leading or
// trailing slash, and Docker Hub single-segment names mapped to library/<name>.
func NormalizeRepository(registryDomain, repository string) string {
	repo := strings.ToLower(strings.Trim(strings.TrimSpace(repository), "/"))
	if repo == "" {
		return ""
	}
	if NormalizeRegistryDomain(registryDomain) == "docker.io" && !strings.Contains(repo, "/") {
		repo = "library/" + repo
	}
	return repo
}

// ValidateImageRule checks the rule shape accepted by the API. Only '*' and '**'
// wildcards are supported; '**' must occupy a whole path segment.
func ValidateImageRule(rule ImageRule) error {
	if rule.Effect != EffectAllow && rule.Effect != EffectDeny {
		return fmt.Errorf("规则动作只能是 allow 或 deny")
	}
	pattern := strings.TrimSpace(rule.Pattern)
	if pattern == "" {
		return fmt.Errorf("镜像规则不能为空")
	}
	if len(pattern) > 256 {
		return fmt.Errorf("镜像规则过长（最多 256 字符）")
	}
	if strings.ContainsAny(pattern, " \t\r\n") {
		return fmt.Errorf("镜像规则不能包含空白字符")
	}
	pattern = strings.Trim(pattern, "/")
	if pattern == "" {
		return fmt.Errorf("镜像规则不能为空")
	}
	for _, seg := range strings.Split(pattern, "/") {
		if seg == "" {
			return fmt.Errorf("镜像规则不能包含空路径段")
		}
		if strings.Contains(seg, "**") && seg != "**" {
			return fmt.Errorf("** 必须独占一个路径段")
		}
	}
	return nil
}

// MatchRepositoryPattern matches a repository path against a pattern where '*'
// matches any run of characters inside one segment and '**' matches zero or
// more whole segments. Matching is anchored to the full repository path.
func MatchRepositoryPattern(pattern, repository string) bool {
	pat := strings.Split(strings.ToLower(strings.Trim(strings.TrimSpace(pattern), "/")), "/")
	repo := strings.Split(strings.ToLower(strings.Trim(strings.TrimSpace(repository), "/")), "/")
	return matchSegments(pat, repo)
}

func matchSegments(pat, repo []string) bool {
	// Dynamic programming over (pattern index, repository index).
	n, m := len(pat), len(repo)
	memo := make([][]int8, n+1)
	for i := range memo {
		memo[i] = make([]int8, m+1)
		for j := range memo[i] {
			memo[i][j] = -1
		}
	}
	var walk func(i, j int) bool
	walk = func(i, j int) bool {
		if v := memo[i][j]; v != -1 {
			return v == 1
		}
		ok := false
		switch {
		case i == n:
			ok = j == m
		case pat[i] == "**":
			// '**' matches zero segments (advance pattern) or one segment (advance repo).
			ok = walk(i+1, j) || (j < m && walk(i, j+1))
		case j == m:
			ok = false
		default:
			ok = matchSegment(pat[i], repo[j]) && walk(i+1, j+1)
		}
		if ok {
			memo[i][j] = 1
		} else {
			memo[i][j] = 0
		}
		return ok
	}
	return walk(0, 0)
}

// matchSegment matches one path segment where '*' matches zero or more chars.
func matchSegment(pattern, segment string) bool {
	p, s := 0, 0
	star, match := -1, 0
	for s < len(segment) {
		if p < len(pattern) && (pattern[p] == segment[s]) {
			p++
			s++
			continue
		}
		if p < len(pattern) && pattern[p] == '*' {
			star = p
			match = s
			p++
			continue
		}
		if star != -1 {
			p = star + 1
			match++
			s = match
			continue
		}
		return false
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// UserPolicy is the effective quota/permission configuration for one user.
type UserPolicy struct {
	UserID          int64       `json:"user_id"`
	Revision        int         `json:"revision"`
	RegistryMode    string      `json:"registry_mode"`
	RegistryGrants  []string    `json:"registry_grants"`
	ImageMode       string      `json:"image_mode"`
	ImageRules      []ImageRule `json:"image_rules"`
	AdminIPMode     string      `json:"admin_ip_mode"`
	AdminIPRules    []string    `json:"admin_ip_rules"`
	QuotaExempt     bool        `json:"quota_exempt"`
	PersonalIPRules []string    `json:"personal_ip_rules"`
}

// GetUserPolicy loads the permission half of a user's policy.
func GetUserPolicy(userID int64) (*UserPolicy, error) {
	u, err := GetUserByID(userID)
	if err != nil {
		return nil, err
	}
	p := &UserPolicy{
		UserID:       u.ID,
		Revision:     u.PolicyRevision,
		RegistryMode: u.RegistryMode,
		ImageMode:    u.ImageMode,
		AdminIPMode:  u.AdminIPMode,
		QuotaExempt:  u.QuotaExempt,
	}
	if p.RegistryMode == "" {
		p.RegistryMode = ModeAll
	}
	if p.ImageMode == "" {
		p.ImageMode = ModeAny
	}
	if p.AdminIPMode == "" {
		p.AdminIPMode = ModeAny
	}
	p.RegistryGrants, _ = ListUserRegistryGrants(userID)
	p.ImageRules, _ = ListUserImageRules(userID)
	p.AdminIPRules, _ = ListAdminUserIPRules(userID)
	p.PersonalIPRules, _ = ListUserIPWhitelist(userID)
	return p, nil
}

func ListUserRegistryGrants(userID int64) ([]string, error) {
	rows, err := DB.Query(`SELECT domain FROM user_registry_grants WHERE user_id = ? ORDER BY domain ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func SetUserRegistryGrants(userID int64, domains []string) error {
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM user_registry_grants WHERE user_id = ?`, userID); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, d := range domains {
		nd := NormalizeRegistryDomain(d)
		if nd == "" || seen[nd] {
			continue
		}
		seen[nd] = true
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO user_registry_grants (user_id, domain) VALUES (?, ?)`, userID, nd,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func ListUserImageRules(userID int64) ([]ImageRule, error) {
	rows, err := DB.Query(
		`SELECT id, effect, registry, pattern FROM user_image_rules WHERE user_id = ? ORDER BY id ASC`, userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ImageRule{}
	for rows.Next() {
		var r ImageRule
		if err := rows.Scan(&r.ID, &r.Effect, &r.Registry, &r.Pattern); err != nil {
			return nil, err
		}
		r.Registry = strings.TrimSpace(r.Registry)
		if r.Registry != "" {
			r.Registry = NormalizeRegistryDomain(r.Registry)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func SetUserImageRules(userID int64, rules []ImageRule) error {
	if len(rules) > MaxImageRules {
		return fmt.Errorf("镜像规则最多 %d 条", MaxImageRules)
	}
	for _, r := range rules {
		if err := ValidateImageRule(r); err != nil {
			return err
		}
	}
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM user_image_rules WHERE user_id = ?`, userID); err != nil {
		return err
	}
	now := Now()
	for _, r := range rules {
		reg := strings.TrimSpace(r.Registry)
		if reg != "" {
			reg = NormalizeRegistryDomain(reg)
		}
		if _, err := tx.Exec(
			`INSERT INTO user_image_rules (user_id, effect, registry, pattern, created_at) VALUES (?, ?, ?, ?, ?)`,
			userID, r.Effect, reg, strings.Trim(strings.TrimSpace(r.Pattern), "/"), now,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func ListAdminUserIPRules(userID int64) ([]string, error) {
	rows, err := DB.Query(`SELECT cidr FROM admin_user_ip_rules WHERE user_id = ? ORDER BY id ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func SetAdminUserIPRules(userID int64, cidrs []string) error {
	normalized, err := normalizeCIDRList(cidrs)
	if err != nil {
		return err
	}
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM admin_user_ip_rules WHERE user_id = ?`, userID); err != nil {
		return err
	}
	now := Now()
	for _, c := range normalized {
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO admin_user_ip_rules (user_id, cidr, created_at) VALUES (?, ?, ?)`, userID, c, now,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// normalizeCIDRList validates and canonicalises a list of IPs / CIDRs.
func normalizeCIDRList(items []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, raw := range items {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		norm, err := NormalizeCIDR(item)
		if err != nil {
			return nil, err
		}
		if seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	return out, nil
}

// NormalizeCIDR validates an IP or CIDR and returns its canonical form: a bare
// IP becomes /32 (IPv4) or /128 (IPv6), and a CIDR is stored as its network
// address so equivalent spellings collapse into one entry.
func NormalizeCIDR(item string) (string, error) {
	item = strings.TrimSpace(item)
	if strings.Contains(item, "/") {
		_, ipnet, err := net.ParseCIDR(item)
		if err != nil {
			return "", fmt.Errorf("无效的 IP 段：%s", item)
		}
		return ipnet.String(), nil
	}
	ip := net.ParseIP(item)
	if ip == nil {
		return "", fmt.Errorf("无效的 IP：%s", item)
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String() + "/32", nil
	}
	return ip.String() + "/128", nil
}

// EvaluateRegistryAccess checks the user's registry scope. Unknown or disabled
// registries are rejected here so a disabled source can never be reached by
// falling back to Docker Hub naming.
func EvaluateRegistryAccess(u *User, domain string) AccessDecision {
	if u == nil {
		return allow()
	}
	canonical := NormalizeRegistryDomain(domain)
	mode := u.RegistryMode
	if mode == "" {
		mode = ModeAll
	}
	switch mode {
	case ModeDenyAll:
		return deny("REGISTRY_DENIED", "该账号不允许访问任何上游 Registry")
	case ModeAllowlist:
		grants, err := ListUserRegistryGrants(u.ID)
		if err != nil {
			return deny("QUOTA_BACKEND_UNAVAILABLE", "读取 Registry 授权失败")
		}
		for _, g := range grants {
			if NormalizeRegistryDomain(g) == canonical {
				return allow()
			}
		}
		return deny("REGISTRY_DENIED", fmt.Sprintf("未授权访问 Registry %s", canonical))
	default: // all_enabled
		return allow()
	}
}

// EvaluateImageAccess checks the user's repository rules against the canonical
// registry + repository pair. Deny rules win inside a layer; at least one allow
// rule must match when image_mode is "rules".
func EvaluateImageAccess(u *User, domain, repository string) AccessDecision {
	if u == nil {
		return allow()
	}
	mode := u.ImageMode
	if mode == "" {
		mode = ModeAny
	}
	canonical := NormalizeRegistryDomain(domain)
	repo := NormalizeRepository(canonical, repository)
	switch mode {
	case ModeAny:
		return allow()
	case ModeDenyAll:
		return deny("IMAGE_DENIED", "该账号不允许拉取任何镜像")
	case ModeRules:
		rules, err := ListUserImageRules(u.ID)
		if err != nil {
			return deny("QUOTA_BACKEND_UNAVAILABLE", "读取镜像规则失败")
		}
		allowed := false
		for _, r := range rules {
			if r.Registry != "" && NormalizeRegistryDomain(r.Registry) != canonical {
				continue
			}
			if !MatchRepositoryPattern(r.Pattern, repo) {
				continue
			}
			if r.Effect == EffectDeny {
				return deny("IMAGE_DENIED", fmt.Sprintf("镜像 %s 被规则拒绝", repo))
			}
			allowed = true
		}
		if !allowed {
			return deny("IMAGE_DENIED", fmt.Sprintf("镜像 %s 不在允许范围内", repo))
		}
		return allow()
	default:
		return allow()
	}
}

// EvaluateIPAccess applies the administrator-enforced IP rules and the user's own
// personal whitelist. Both layers intersect: a personal list can only narrow the
// administrator's rules, never widen them.
func EvaluateIPAccess(u *User, ip string) AccessDecision {
	if u == nil {
		return allow()
	}
	mode := u.AdminIPMode
	if mode == "" {
		mode = ModeAny
	}
	switch mode {
	case ModeDenyAll:
		return deny("IP_DENIED", "该账号不允许从任何 IP 访问")
	case ModeAllowlist:
		rules, err := ListAdminUserIPRules(u.ID)
		if err != nil {
			return deny("QUOTA_BACKEND_UNAVAILABLE", "读取 IP 规则失败")
		}
		if !ipMatchesAny(ip, rules) {
			return deny("IP_DENIED", "当前 IP 不在管理员允许范围内")
		}
	}
	personal, err := ListUserIPWhitelist(u.ID)
	if err != nil {
		// A lookup failure must never widen access: fail closed.
		return deny("QUOTA_BACKEND_UNAVAILABLE", "读取 IP 白名单失败")
	}
	if len(personal) > 0 && !ipMatchesAny(ip, personal) {
		return deny("IP_DENIED", "当前 IP 不在个人白名单内")
	}
	return allow()
}

// EvaluateResourceAccess runs every permission layer in a fixed order: account
// state, IP, registry, then repository. Any explicit deny ends the evaluation.
func EvaluateResourceAccess(u *User, ip, registryDomain, repository string, now time.Time) AccessDecision {
	if u == nil {
		return allow()
	}
	switch u.AccountState(now) {
	case StatusDisabled:
		return deny("ACCOUNT_DISABLED", "账号已被停用")
	case "expired":
		return deny("ACCOUNT_EXPIRED", "账号已过期")
	}
	if u.MustChangePassword {
		return deny("MUST_CHANGE_PASSWORD", "请先修改默认密码后再使用资源")
	}
	if d := EvaluateIPAccess(u, ip); !d.Allowed {
		return d
	}
	if d := EvaluateRegistryAccess(u, registryDomain); !d.Allowed {
		return d
	}
	if d := EvaluateImageAccess(u, registryDomain, repository); !d.Allowed {
		return d
	}
	return allow()
}

func ipMatchesAny(ip string, list []string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	if v4 := parsed.To4(); v4 != nil {
		parsed = v4
	}
	for _, item := range list {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			if _, ipnet, err := net.ParseCIDR(item); err == nil && ipnet.Contains(parsed) {
				return true
			}
			continue
		}
		if other := net.ParseIP(item); other != nil && other.Equal(parsed) {
			return true
		}
	}
	return false
}

// UserPolicyPatch carries a partial update to a user's quota and permission
// configuration. Nil fields are left untouched.
type UserPolicyPatch struct {
	Status                 *string
	DisabledReason         *string
	ExpiresAt              *string
	DailyPullLimit         *int
	MonthlyPullLimit       *int
	DailyEgressBytes       *int64
	MonthlyEgressBytes     *int64
	MaxConcurrentTransfers *int
	RequestRatePerSecond   *int
	RequestBurst           *int
	EgressBytesPerSecond   *int64
	RegistryMode           *string
	ImageMode              *string
	AdminIPMode            *string
	QuotaExempt            *bool
	RegistryGrants         *[]string
	ImageRules             *[]ImageRule
	AdminIPRules           *[]string
}

// ValidateUserPolicyPatch checks every field before anything is written so a
// bad value cannot leave a half-applied policy.
func ValidateUserPolicyPatch(p UserPolicyPatch) error {
	if p.Status != nil && *p.Status != StatusEnabled && *p.Status != StatusDisabled {
		return fmt.Errorf("status 只能是 enabled 或 disabled")
	}
	if p.ExpiresAt != nil && *p.ExpiresAt != "" {
		if _, err := ParseTime(*p.ExpiresAt); err != nil {
			return fmt.Errorf("expires_at 需为 RFC3339 时间")
		}
	}
	if p.DailyPullLimit != nil && (*p.DailyPullLimit < 0 || *p.DailyPullLimit > 100000) {
		return fmt.Errorf("每日拉取上限需为 0-100000")
	}
	if p.MonthlyPullLimit != nil && (*p.MonthlyPullLimit < 0 || *p.MonthlyPullLimit > 10000000) {
		return fmt.Errorf("每月拉取上限需为 0-10000000")
	}
	if p.DailyEgressBytes != nil && *p.DailyEgressBytes < 0 {
		return fmt.Errorf("每日流量上限不能为负数")
	}
	if p.MonthlyEgressBytes != nil && *p.MonthlyEgressBytes < 0 {
		return fmt.Errorf("每月流量上限不能为负数")
	}
	if p.MaxConcurrentTransfers != nil && (*p.MaxConcurrentTransfers < 0 || *p.MaxConcurrentTransfers > 1024) {
		return fmt.Errorf("并发上限需为 0-1024")
	}
	if p.RequestRatePerSecond != nil && (*p.RequestRatePerSecond < 0 || *p.RequestRatePerSecond > 100000) {
		return fmt.Errorf("请求速率需为 0-100000")
	}
	if p.RequestBurst != nil && (*p.RequestBurst < 0 || *p.RequestBurst > 100000) {
		return fmt.Errorf("请求突发需为 0-100000")
	}
	if p.EgressBytesPerSecond != nil && *p.EgressBytesPerSecond < 0 {
		return fmt.Errorf("带宽上限不能为负数")
	}
	if p.RegistryMode != nil {
		switch *p.RegistryMode {
		case ModeAll, ModeAllowlist, ModeDenyAll:
		default:
			return fmt.Errorf("registry_mode 只能是 all_enabled / allowlist / deny_all")
		}
	}
	if p.ImageMode != nil {
		switch *p.ImageMode {
		case ModeAny, ModeRules, ModeDenyAll:
		default:
			return fmt.Errorf("image_mode 只能是 any / rules / deny_all")
		}
	}
	if p.AdminIPMode != nil {
		switch *p.AdminIPMode {
		case ModeAny, ModeAllowlist, ModeDenyAll:
		default:
			return fmt.Errorf("admin_ip_mode 只能是 any / allowlist / deny_all")
		}
	}
	if p.ImageRules != nil {
		if len(*p.ImageRules) > MaxImageRules {
			return fmt.Errorf("镜像规则最多 %d 条", MaxImageRules)
		}
		for _, r := range *p.ImageRules {
			if err := ValidateImageRule(r); err != nil {
				return err
			}
		}
	}
	if p.AdminIPRules != nil {
		if _, err := normalizeCIDRList(*p.AdminIPRules); err != nil {
			return err
		}
	}
	return nil
}

// CountActiveAdmins counts enabled, non-expired administrators other than
// excludeID. Expiry is compared as an absolute instant (parsed time), never as a
// string, so offsets such as +14:00 cannot make an expired admin look active.
func CountActiveAdmins(excludeID int64) (int, error) {
	rows, err := DB.Query(
		`SELECT id, COALESCE(expires_at,'') FROM users
		 WHERE role = 'admin' AND id != ? AND COALESCE(status,'enabled') = 'enabled'`,
		excludeID,
	)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	now := time.Now()
	n := 0
	for rows.Next() {
		var id int64
		var expires string
		if err := rows.Scan(&id, &expires); err != nil {
			return 0, err
		}
		if expires == "" {
			n++
			continue
		}
		exp, err := ParseTime(expires)
		if err != nil {
			// Unparseable expiry is treated as expired (fail closed).
			continue
		}
		if now.Before(exp) {
			n++
		}
	}
	return n, rows.Err()
}

// ErrLastAdmin is returned when an update would leave the system without any
// active, non-expired administrator.
var ErrLastAdmin = errors.New("至少需要保留一个可用的管理员账号")

// CountActiveAdminsTx counts active administrators other than excludeID using
// the caller's transaction, so the check and the write cannot be split.
func CountActiveAdminsTx(tx *sql.Tx, excludeID int64) (int, error) {
	rows, err := tx.Query(
		`SELECT id, COALESCE(expires_at,'') FROM users
		 WHERE role = 'admin' AND id != ? AND COALESCE(status,'enabled') = 'enabled'`,
		excludeID,
	)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	now := time.Now()
	n := 0
	for rows.Next() {
		var id int64
		var expires string
		if err := rows.Scan(&id, &expires); err != nil {
			return 0, err
		}
		if expires == "" {
			n++
			continue
		}
		exp, err := ParseTime(expires)
		if err != nil || !now.Before(exp) {
			continue
		}
		n++
	}
	return n, rows.Err()
}

// applyPolicyTx writes a validated policy patch inside the caller's transaction.
func applyPolicyTx(tx *sql.Tx, userID int64, p UserPolicyPatch) error {
	sets := []string{}
	args := []any{}
	add := func(col string, v any) {
		sets = append(sets, col+" = ?")
		args = append(args, v)
	}
	if p.Status != nil {
		add("status", *p.Status)
	}
	if p.DisabledReason != nil {
		add("disabled_reason", *p.DisabledReason)
	}
	if p.ExpiresAt != nil {
		if *p.ExpiresAt == "" {
			add("expires_at", nil)
		} else {
			// Normalise to UTC so comparisons are always by absolute instant.
			if t, err := ParseTime(*p.ExpiresAt); err == nil {
				add("expires_at", t.UTC().Format(time.RFC3339))
			} else {
				add("expires_at", *p.ExpiresAt)
			}
		}
	}
	if p.DailyPullLimit != nil {
		add("daily_pull_limit", *p.DailyPullLimit)
	}
	if p.MonthlyPullLimit != nil {
		add("monthly_pull_limit", *p.MonthlyPullLimit)
	}
	if p.DailyEgressBytes != nil {
		add("daily_egress_bytes", *p.DailyEgressBytes)
	}
	if p.MonthlyEgressBytes != nil {
		add("monthly_egress_bytes", *p.MonthlyEgressBytes)
	}
	if p.MaxConcurrentTransfers != nil {
		add("max_concurrent_transfers", *p.MaxConcurrentTransfers)
	}
	if p.RequestRatePerSecond != nil {
		add("request_rate_per_second", *p.RequestRatePerSecond)
	}
	if p.RequestBurst != nil {
		add("request_burst", *p.RequestBurst)
	}
	if p.EgressBytesPerSecond != nil {
		add("egress_bytes_per_second", *p.EgressBytesPerSecond)
	}
	if p.RegistryMode != nil {
		add("registry_mode", *p.RegistryMode)
	}
	if p.ImageMode != nil {
		add("image_mode", *p.ImageMode)
	}
	if p.AdminIPMode != nil {
		add("admin_ip_mode", *p.AdminIPMode)
	}
	if p.QuotaExempt != nil {
		if *p.QuotaExempt {
			add("quota_exempt", 1)
		} else {
			add("quota_exempt", 0)
		}
	}
	if len(sets) > 0 || p.RegistryGrants != nil || p.ImageRules != nil || p.AdminIPRules != nil {
		sets = append(sets, "policy_revision = policy_revision + 1", "updated_at = ?")
		args = append(args, Now(), userID)
		if _, err := tx.Exec(`UPDATE users SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...); err != nil {
			return err
		}
	}
	if p.RegistryGrants != nil {
		if _, err := tx.Exec(`DELETE FROM user_registry_grants WHERE user_id = ?`, userID); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, d := range *p.RegistryGrants {
			nd := NormalizeRegistryDomain(d)
			if nd == "" || seen[nd] {
				continue
			}
			seen[nd] = true
			if _, err := tx.Exec(
				`INSERT OR IGNORE INTO user_registry_grants (user_id, domain) VALUES (?, ?)`, userID, nd,
			); err != nil {
				return err
			}
		}
	}
	if p.ImageRules != nil {
		if _, err := tx.Exec(`DELETE FROM user_image_rules WHERE user_id = ?`, userID); err != nil {
			return err
		}
		now := Now()
		for _, r := range *p.ImageRules {
			reg := strings.TrimSpace(r.Registry)
			if reg != "" {
				reg = NormalizeRegistryDomain(reg)
			}
			if _, err := tx.Exec(
				`INSERT INTO user_image_rules (user_id, effect, registry, pattern, created_at) VALUES (?, ?, ?, ?, ?)`,
				userID, r.Effect, reg, strings.Trim(strings.TrimSpace(r.Pattern), "/"), now,
			); err != nil {
				return err
			}
		}
	}
	if p.AdminIPRules != nil {
		normalized, err := normalizeCIDRList(*p.AdminIPRules)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM admin_user_ip_rules WHERE user_id = ?`, userID); err != nil {
			return err
		}
		now := Now()
		for _, c := range normalized {
			if _, err := tx.Exec(
				`INSERT OR IGNORE INTO admin_user_ip_rules (user_id, cidr, created_at) VALUES (?, ?, ?)`, userID, c, now,
			); err != nil {
				return err
			}
		}
	}
	return nil
}

// UpdateUserPolicy applies a validated patch atomically: the user row, the
// related rule tables and the policy revision all change in one transaction.
func UpdateUserPolicy(userID int64, p UserPolicyPatch) error {
	if err := ValidateUserPolicyPatch(p); err != nil {
		return err
	}
	if _, err := GetUserByID(userID); err != nil {
		return err
	}
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := applyPolicyTx(tx, userID, p); err != nil {
		return err
	}
	return tx.Commit()
}

// AccountUpdate is a full account edit applied in a single transaction: account
// fields, policy, token expiry and session invalidation either all apply or none.
type AccountUpdate struct {
	Username       *string
	Role           *string
	Password       *string
	TokenExpiresAt *string
	Policy         UserPolicyPatch
}

// UpdateUserAccount validates and applies every part of an admin account edit
// atomically. The last-admin guard runs inside the same transaction.
func UpdateUserAccount(userID int64, upd AccountUpdate) error {
	if err := ValidateUserPolicyPatch(upd.Policy); err != nil {
		return err
	}
	if upd.Role != nil && *upd.Role != RoleAdmin && *upd.Role != RoleUser {
		return fmt.Errorf("invalid role")
	}
	if upd.Password != nil && (len(*upd.Password) < 8 || len(*upd.Password) > 128) {
		return fmt.Errorf("密码长度需为 8-128 位")
	}
	if upd.TokenExpiresAt != nil && *upd.TokenExpiresAt != "" {
		if _, err := ParseTime(*upd.TokenExpiresAt); err != nil {
			return fmt.Errorf("token_expires_at 需为 RFC3339 时间")
		}
	}
	if upd.Username != nil {
		name := strings.TrimSpace(*upd.Username)
		if name == "" {
			return fmt.Errorf("用户名不能为空")
		}
	}

	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var curName, curRole, curStatus string
	var curExpires sql.NullString
	if err := tx.QueryRow(
		`SELECT username, role, COALESCE(status,'enabled'), expires_at FROM users WHERE id = ?`, userID,
	).Scan(&curName, &curRole, &curStatus, &curExpires); err != nil {
		if err == sql.ErrNoRows {
			return ErrUserNotFound
		}
		return err
	}

	// Resolve the post-update account state for the last-admin guard.
	newRole := curRole
	if upd.Role != nil {
		newRole = *upd.Role
	}
	newStatus := curStatus
	if upd.Policy.Status != nil {
		newStatus = *upd.Policy.Status
	}
	newExpires := curExpires.String
	if upd.Policy.ExpiresAt != nil {
		newExpires = *upd.Policy.ExpiresAt
	}
	if curRole == RoleAdmin {
		losing := newRole != RoleAdmin || newStatus == StatusDisabled
		if !losing && newExpires != "" {
			exp, perr := ParseTime(newExpires)
			if perr != nil || !time.Now().Before(exp) {
				losing = true
			}
		}
		if losing {
			others, err := CountActiveAdminsTx(tx, userID)
			if err != nil {
				return err
			}
			if others == 0 {
				return ErrLastAdmin
			}
		}
	}

	if upd.Username != nil {
		name := strings.TrimSpace(*upd.Username)
		if !strings.EqualFold(name, curName) {
			if err := ValidateUsername(name); err != nil {
				return err
			}
			var existing int64
			if err := tx.QueryRow(
				`SELECT id FROM users WHERE username = ? COLLATE NOCASE AND id != ?`, name, userID,
			).Scan(&existing); err == nil {
				return ErrUserExists
			}
			if _, err := tx.Exec(`UPDATE users SET username = ?, updated_at = ? WHERE id = ?`, name, Now(), userID); err != nil {
				return err
			}
		}
	}
	if upd.Role != nil {
		if _, err := tx.Exec(`UPDATE users SET role = ?, updated_at = ? WHERE id = ?`, *upd.Role, Now(), userID); err != nil {
			return err
		}
	}
	dropSessions := false
	if upd.Password != nil {
		hash, err := HashPassword(*upd.Password)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(
			`UPDATE users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = ?`,
			hash, Now(), userID,
		); err != nil {
			return err
		}
		dropSessions = true
	}
	if err := applyPolicyTx(tx, userID, upd.Policy); err != nil {
		return err
	}
	if upd.TokenExpiresAt != nil {
		var val any
		if *upd.TokenExpiresAt != "" {
			t, err := ParseTime(*upd.TokenExpiresAt)
			if err != nil {
				return fmt.Errorf("token_expires_at 需为 RFC3339 时间")
			}
			val = t.UTC().Format(time.RFC3339)
		}
		if _, err := tx.Exec(
			`UPDATE user_access_tokens SET expires_at = ? WHERE user_id = ? AND status = 'active'`, val, userID,
		); err != nil {
			return err
		}
	}
	if newStatus == StatusDisabled {
		dropSessions = true
	}
	if dropSessions {
		if _, err := tx.Exec(`DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
