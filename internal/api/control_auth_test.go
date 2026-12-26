// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/oidcauth"
	"github.com/zyvorai/netra/internal/store"
)

// openRoutes need no bearer credential by design: probes, the login exchange
// (checks the key itself), /metrics (own token) and the ChatOps webhooks
// (request signatures). Anything added here is a deliberate decision.
var openRoutes = map[string]bool{
	"GET /healthz": true, "GET /livez": true, "GET /readyz": true,
	"GET /api/v1/session": true, "POST /api/v1/session": true, "DELETE /api/v1/session": true,
	"GET /metrics": true, "POST /chatops/slack": true, "POST /chatops/teams": true,
}

var agentRouteRE = regexp.MustCompile(`mux\.Handle\("([A-Z]+ [^"]+)", s\.agentAuth\(`)

func agentRoutes(t *testing.T) map[string]bool {
	t.Helper()
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, m := range agentRouteRE.FindAllStringSubmatch(string(src), -1) {
		out[m[1]] = true
	}
	if len(out) == 0 {
		t.Fatal("no agent routes parsed")
	}
	return out
}

func concreteRoute(pattern string) (string, string) {
	method, path, _ := strings.Cut(pattern, " ")
	return method, regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(path, "1")
}

func sortedRoutes(t *testing.T) []string {
	var out []string
	for p := range registeredPatterns(t) {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// Every registered route, driven through the real handler chain: no route may
// answer a caller with no credential or a wrong one.
func TestEveryRouteRejectsMissingAndWrongCredentials(t *testing.T) {
	e := newAuthEnv(t, false)
	before := e.srv.store.Config().Revision
	for _, pat := range sortedRoutes(t) {
		if openRoutes[pat] {
			continue
		}
		method, path := concreteRoute(pat)
		for name, hdr := range map[string]map[string]string{
			"none":          nil,
			"wrong bearer":  {"Authorization": "Bearer not-the-key"},
			"key prefix":    {"Authorization": "Bearer " + testAPIKey[:len(testAPIKey)-1]},
			"wrong agent":   {"X-Netra-Agent-Key": "nope"},
			"basic auth":    {"Authorization": "Basic " + testAPIKey},
			"forged cookie": {"Cookie": sessionCookie + "=9999999999." + strings.Repeat("0", 64)},
		} {
			if rec := e.do(method, path, "", "{}", hdr); rec.Code != http.StatusUnauthorized {
				t.Errorf("%s with %s: got %d, want 401", pat, name, rec.Code)
			}
		}
	}
	if after := e.srv.store.Config().Revision; after != before {
		t.Fatalf("unauthenticated requests changed the config: %d -> %d", before, after)
	}
}

// The agent key and the operator key are separate trust domains.
func TestAgentAndAPIKeysAreNotInterchangeable(t *testing.T) {
	e := newAuthEnv(t, false)
	agents := agentRoutes(t)
	for _, pat := range sortedRoutes(t) {
		if openRoutes[pat] {
			continue
		}
		method, path := concreteRoute(pat)
		switch {
		case agents[pat]:
			if rec := e.do(method, path, testAPIKey, "{}", nil); rec.Code != http.StatusUnauthorized {
				t.Errorf("agent route %s accepted the API key: %d", pat, rec.Code)
			}
		case pat == "GET /api/v1/ebpf/config": // authOrAgent: the one shared read
		default:
			if rec := e.do(method, path, "", "{}", map[string]string{"X-Netra-Agent-Key": "agent-key"}); rec.Code != http.StatusUnauthorized {
				t.Errorf("%s accepted the agent key: %d", pat, rec.Code)
			}
			if rec := e.do(method, path, "agent-key", "{}", nil); rec.Code != http.StatusUnauthorized {
				t.Errorf("%s accepted the agent key as a bearer: %d", pat, rec.Code)
			}
		}
	}
}

// Every route above the caller's role answers 403 through the real chain, not
// only through requiredRole.
func TestEveryRouteEnforcesItsRole(t *testing.T) {
	e := newAuthEnv(t, true)
	agents := agentRoutes(t)
	tokens := map[oidcauth.Role]string{oidcauth.RoleViewer: e.idp.role(t, "viewer"), oidcauth.RoleOperator: e.idp.role(t, "operator")}
	before := e.srv.store.Config().Revision
	denied := 0
	for _, pat := range sortedRoutes(t) {
		if openRoutes[pat] || agents[pat] || pat == "GET /api/v1/ebpf/config" {
			continue
		}
		method, path := concreteRoute(pat)
		req := httptest.NewRequest(method, path, nil)
		req.Pattern = pat
		need := requiredRole(req)
		for role, tok := range tokens {
			if role.AtLeast(need) {
				continue
			}
			denied++
			if rec := e.do(method, path, tok, "{}", nil); rec.Code != http.StatusForbidden {
				t.Errorf("%s as %s: got %d, want 403 (needs %s)", pat, role, rec.Code, need)
			}
		}
	}
	if denied < 100 {
		t.Fatalf("only %d denials exercised", denied)
	}
	if after := e.srv.store.Config().Revision; after != before {
		t.Fatalf("denied requests changed the config: %d -> %d", before, after)
	}
}

func scopedEnv(t *testing.T, creds string) *authEnv {
	t.Helper()
	path := filepath.Join(t.TempDir(), "creds.json")
	if err := os.WriteFile(path, []byte(creds), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETRA_API_KEY", testAPIKey)
	t.Setenv("NETRA_AGENT_KEY", "agent-key")
	t.Setenv("NETRA_CHATOPS_API_KEY", "")
	t.Setenv("NETRA_WORKLOAD_CONSOLE", "true")
	t.Setenv("NETRA_AGENT_MTLS", "")
	t.Setenv("NETRA_SERVICE_CREDENTIALS_FILE", path)
	e := &authEnv{t: t, srv: New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, store.New())}
	e.h = e.srv.Handler()
	return e
}

func TestScopedAdminCredentialIsRefusedOnEveryAdminOnlyRoute(t *testing.T) {
	for _, dim := range []string{"namespaces", "clusters", "tenants"} {
		t.Run(dim, func(t *testing.T) {
			e := scopedEnv(t, `[{"id":"a","key":"scoped-admin","role":"admin","`+dim+`":["x"]}]`)
			before := e.srv.store.Config().Revision
			for pat := range adminOnly {
				method, path := concreteRoute(pat)
				if rec := e.do(method, path, "scoped-admin", "{}", nil); rec.Code != http.StatusForbidden {
					t.Errorf("%s: got %d, want 403", pat, rec.Code)
				}
			}
			if e.srv.store.Config().Revision != before {
				t.Fatal("config changed")
			}
		})
	}
}

func TestSessionCookieRejectsTamperedAndExpired(t *testing.T) {
	e := newAuthEnv(t, false)
	whoami := func(value string) int {
		return e.do("GET", "/api/v1/whoami", "", "", map[string]string{"Cookie": sessionCookie + "=" + value}).Code
	}
	good := e.srv.mintSession(time.Now().Add(time.Hour))
	if c := whoami(good); c != http.StatusOK {
		t.Fatalf("valid session: %d", c)
	}
	exp, sig, _ := strings.Cut(good, ".")
	n, err := strconv.ParseInt(exp, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	other := &Server{apiKey: "rotated-key"}
	for name, v := range map[string]string{
		"expired":           e.srv.mintSession(time.Now().Add(-2 * time.Second)),
		"extended expiry":   strconv.FormatInt(n+86400, 10) + "." + sig,
		"other key":         other.mintSession(time.Now().Add(time.Hour)),
		"truncated sig":     exp + "." + sig[:len(sig)-2],
		"no signature":      exp,
		"non-numeric":       "never." + sig,
		"empty":             "",
		"api key as cookie": testAPIKey,
	} {
		if c := whoami(v); c != http.StatusUnauthorized {
			t.Errorf("%s: got %d, want 401", name, c)
		}
	}
}

func TestServiceCredentialFileIsValidated(t *testing.T) {
	for name, body := range map[string]string{
		"not json":     `{`,
		"no id":        `[{"key":"k","role":"viewer"}]`,
		"no role":      `[{"id":"a","key":"k"}]`,
		"unknown role": `[{"id":"a","key":"k","role":"root"}]`,
		"role none":    `[{"id":"a","key":"k","role":"none"}]`,
		"no key":       `[{"id":"a","role":"viewer"}]`,
		"plain hash":   `[{"id":"a","keyHash":"not-bcrypt","role":"viewer"}]`,
	} {
		path := filepath.Join(t.TempDir(), "c.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := loadServiceCreds(path); err == nil {
			t.Errorf("%s: accepted %+v", name, got)
		}
	}
	if _, err := loadServiceCreds(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a missing file must be an error")
	}
}
