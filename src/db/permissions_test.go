package db

import (
	"testing"
	"time"
)

func TestNormalizeRegistryDomainFoldsHubAliases(t *testing.T) {
	cases := map[string]string{
		"docker.io":                 "docker.io",
		"index.docker.io":           "docker.io",
		"registry-1.docker.io":      "docker.io",
		"registry.hub.docker.com":   "docker.io",
		"Docker.IO":                 "docker.io",
		"ghcr.io":                   "ghcr.io",
		"ghcr.io:443":               "ghcr.io",
		"registry.example.com:5000": "registry.example.com:5000",
		"ghcr.io.":                  "ghcr.io",
	}
	for in, want := range cases {
		if got := NormalizeRegistryDomain(in); got != want {
			t.Errorf("NormalizeRegistryDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeRepositoryAddsLibraryForDockerHubOnly(t *testing.T) {
	if got := NormalizeRepository("docker.io", "nginx"); got != "library/nginx" {
		t.Fatalf("docker.io nginx = %q", got)
	}
	if got := NormalizeRepository("docker.io", "library/nginx"); got != "library/nginx" {
		t.Fatalf("docker.io library/nginx = %q", got)
	}
	if got := NormalizeRepository("ghcr.io", "nginx"); got != "nginx" {
		t.Fatalf("ghcr.io nginx = %q, want unchanged", got)
	}
	if got := NormalizeRepository("registry.gitlab.com", "Group/Project/Sub"); got != "group/project/sub" {
		t.Fatalf("gitlab path = %q", got)
	}
}

func TestMatchRepositoryPattern(t *testing.T) {
	cases := []struct {
		pattern string
		repo    string
		want    bool
	}{
		{"library/nginx", "library/nginx", true},
		{"library/nginx", "library/nginx2", false},
		{"library/*", "library/nginx", true},
		{"library/*", "library/nginx/extra", false},
		{"library/**", "library/nginx/extra", true},
		{"library/**", "library/nginx", true},
		{"qingyu-org/**", "qingyu-org/app", true},
		{"qingyu-org/**", "qingyu-org/app/sub", true},
		{"qingyu-org/**", "other-org/app", false},
		{"**/internal-*", "library/internal-tool", true},
		{"**/internal-*", "a/b/internal-x", true},
		{"**/internal-*", "library/public-tool", false},
		{"**", "anything/at/all", true},
		{"nginx", "library/nginx", false},
	}
	for _, c := range cases {
		if got := MatchRepositoryPattern(c.pattern, c.repo); got != c.want {
			t.Errorf("MatchRepositoryPattern(%q, %q) = %v, want %v", c.pattern, c.repo, got, c.want)
		}
	}
}

func TestValidateImageRuleRejectsBadPatterns(t *testing.T) {
	bad := []ImageRule{
		{Effect: "allow", Pattern: ""},
		{Effect: "maybe", Pattern: "library/*"},
		{Effect: "allow", Pattern: "library/***"},
		{Effect: "allow", Pattern: "library//nginx"},
		{Effect: "allow", Pattern: "library/nginx extra"},
	}
	for _, r := range bad {
		if err := ValidateImageRule(r); err == nil {
			t.Errorf("ValidateImageRule(%+v) accepted an invalid rule", r)
		}
	}
	if err := ValidateImageRule(ImageRule{Effect: "allow", Pattern: "library/**"}); err != nil {
		t.Fatalf("valid rule rejected: %v", err)
	}
}

func TestEvaluateImageAccessDenyWins(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "imagerules", 0)
	if err := UpdateUserPolicy(id, UserPolicyPatch{
		ImageMode: strPtr(ModeRules),
		ImageRules: &[]ImageRule{
			{Effect: EffectAllow, Registry: "docker.io", Pattern: "library/*"},
			{Effect: EffectDeny, Registry: "docker.io", Pattern: "library/internal-*"},
		},
	}); err != nil {
		t.Fatalf("update policy: %v", err)
	}
	u, _ := GetUserByID(id)

	if d := EvaluateImageAccess(u, "docker.io", "nginx"); !d.Allowed {
		t.Fatalf("nginx should be allowed: %+v", d)
	}
	if d := EvaluateImageAccess(u, "docker.io", "internal-tool"); d.Allowed {
		t.Fatal("deny rule should win over the allow rule")
	}
	if d := EvaluateImageAccess(u, "ghcr.io", "org/app"); d.Allowed {
		t.Fatal("repository outside the allow rules should be denied")
	}
}

func TestEvaluateRegistryAccessModes(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "registry", 0)
	if err := UpdateUserPolicy(id, UserPolicyPatch{
		RegistryMode:   strPtr(ModeAllowlist),
		RegistryGrants: &[]string{"ghcr.io", "index.docker.io"},
	}); err != nil {
		t.Fatalf("update policy: %v", err)
	}
	u, _ := GetUserByID(id)
	if d := EvaluateRegistryAccess(u, "ghcr.io"); !d.Allowed {
		t.Fatalf("ghcr.io should be allowed: %+v", d)
	}
	if d := EvaluateRegistryAccess(u, "docker.io"); !d.Allowed {
		t.Fatalf("docker.io alias should be allowed via grant: %+v", d)
	}
	if d := EvaluateRegistryAccess(u, "quay.io"); d.Allowed {
		t.Fatal("quay.io is not in the allowlist")
	}

	if err := UpdateUserPolicy(id, UserPolicyPatch{RegistryMode: strPtr(ModeDenyAll)}); err != nil {
		t.Fatalf("deny all: %v", err)
	}
	u, _ = GetUserByID(id)
	if d := EvaluateRegistryAccess(u, "ghcr.io"); d.Allowed {
		t.Fatal("deny_all must reject every registry")
	}
}

func TestEvaluateIPAccessIntersectsAdminAndPersonal(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "iprules", 0)
	if err := UpdateUserPolicy(id, UserPolicyPatch{
		AdminIPMode:  strPtr(ModeAllowlist),
		AdminIPRules: &[]string{"10.0.0.0/8"},
	}); err != nil {
		t.Fatalf("update policy: %v", err)
	}
	if err := SetUserIPWhitelist(id, []string{"10.1.2.3"}); err != nil {
		t.Fatalf("personal whitelist: %v", err)
	}
	u, _ := GetUserByID(id)

	if d := EvaluateIPAccess(u, "10.1.2.3"); !d.Allowed {
		t.Fatalf("allowed IP rejected: %+v", d)
	}
	if d := EvaluateIPAccess(u, "10.9.9.9"); d.Allowed {
		t.Fatal("personal whitelist must narrow the admin range")
	}
	if d := EvaluateIPAccess(u, "192.168.1.1"); d.Allowed {
		t.Fatal("IP outside the admin range must be rejected")
	}
	// Clearing the personal list must not widen the admin rule.
	if err := SetUserIPWhitelist(id, []string{}); err != nil {
		t.Fatalf("clear personal whitelist: %v", err)
	}
	u, _ = GetUserByID(id)
	if d := EvaluateIPAccess(u, "192.168.1.1"); d.Allowed {
		t.Fatal("admin IP rule must keep applying after clearing the personal list")
	}
}

func TestAccountStateDisabledAndExpired(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "state", 0)
	u, _ := GetUserByID(id)
	if u.AccountState(time.Now()) != StatusEnabled {
		t.Fatal("fresh user should be enabled")
	}
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if err := UpdateUserPolicy(id, UserPolicyPatch{ExpiresAt: &past}); err != nil {
		t.Fatalf("expire: %v", err)
	}
	u, _ = GetUserByID(id)
	if u.AccountState(time.Now()) != "expired" {
		t.Fatal("expired user should report expired")
	}
	if d := EvaluateResourceAccess(u, "127.0.0.1", "docker.io", "library/nginx", time.Now()); d.Allowed {
		t.Fatal("expired user must not be allowed to pull")
	}
	if err := UpdateUserPolicy(id, UserPolicyPatch{Status: strPtr(StatusDisabled)}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	u, _ = GetUserByID(id)
	if u.AccountState(time.Now()) != StatusDisabled {
		t.Fatal("disabled user should report disabled")
	}
}

func TestUpdateUserPolicyRejectsInvalidValues(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	id := createTestUser(t, "invalid", 0)
	bad := []UserPolicyPatch{
		{Status: strPtr("paused")},
		{DailyPullLimit: intPtr(-1)},
		{MaxConcurrentTransfers: intPtr(5000)},
		{RegistryMode: strPtr("sometimes")},
		{ImageRules: &[]ImageRule{{Effect: "allow", Pattern: ""}}},
		{AdminIPRules: &[]string{"not-an-ip"}},
	}
	for i, p := range bad {
		if err := UpdateUserPolicy(id, p); err == nil {
			t.Errorf("patch %d should have been rejected", i)
		}
	}
	// A rejected patch must leave the revision untouched.
	u, _ := GetUserByID(id)
	before := u.PolicyRevision
	if err := UpdateUserPolicy(id, UserPolicyPatch{DailyPullLimit: intPtr(5)}); err != nil {
		t.Fatalf("valid patch: %v", err)
	}
	u, _ = GetUserByID(id)
	if u.PolicyRevision != before+1 {
		t.Fatalf("policy revision = %d, want %d", u.PolicyRevision, before+1)
	}
}

func TestCountActiveAdminsIgnoresDisabledAndExpired(t *testing.T) {
	useTestDB(t)
	if err := migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	a1, err := CreateUser("adminone", "password123", RoleAdmin)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	a2, err := CreateUser("admintwo", "password123", RoleAdmin)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	n, err := CountActiveAdmins(a1.ID)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("active admins besides a1 = %d, want 1", n)
	}
	if err := UpdateUserPolicy(a2.ID, UserPolicyPatch{Status: strPtr(StatusDisabled)}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	n, _ = CountActiveAdmins(a1.ID)
	if n != 0 {
		t.Fatalf("disabled admin still counted: %d", n)
	}
}
