// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/oidcauth"
)

// scopeClosedGET lists every read that refuses scoped principals because its
// handler does not filter by scope. A new GET route must be added here (closed
// by default) or to scopeFilteredGET / scopeNeutralGET once its handler
// filters; TestEveryRouteHasAScopeClass fails until one of them names it.
var scopeClosedGET = map[string]bool{
	"GET /api/v1/agents":                        true,
	"GET /api/v1/ai/brief":                      true,
	"GET /api/v1/ai/congestion-brief":           true,
	"GET /api/v1/ai/digest":                     true,
	"GET /api/v1/ai/status":                     true,
	"GET /api/v1/ai/suggestions":                true,
	"GET /api/v1/audit":                         true,
	"GET /api/v1/audit/summary":                 true,
	"GET /api/v1/baselines":                     true,
	"GET /api/v1/capacity/forecast":             true,
	"GET /api/v1/capture/history":               true,
	"GET /api/v1/capture/status":                true,
	"GET /api/v1/capture/summaries":             true,
	"GET /api/v1/compliance":                    true,
	"GET /api/v1/dns/board":                     true,
	"GET /api/v1/drops/explain":                 true,
	"GET /api/v1/ebpf/ai-destinations":          true,
	"GET /api/v1/ebpf/app-categories":           true,
	"GET /api/v1/ebpf/attachments":              true,
	"GET /api/v1/ebpf/auto-mitigate":            true,
	"GET /api/v1/ebpf/auto-mitigate/preview":    true,
	"GET /api/v1/ebpf/capabilities":             true,
	"GET /api/v1/ebpf/capdrift":                 true,
	"GET /api/v1/ebpf/census":                   true,
	"GET /api/v1/ebpf/config":                   true,
	"GET /api/v1/ebpf/coverage":                 true,
	"GET /api/v1/ebpf/deny-leases":              true,
	"GET /api/v1/ebpf/deny-leases/history":      true,
	"GET /api/v1/ebpf/deny-leases/rails":        true,
	"GET /api/v1/ebpf/diagnose":                 true,
	"GET /api/v1/ebpf/dns-findings":             true,
	"GET /api/v1/ebpf/drop-info":                true,
	"GET /api/v1/ebpf/drops":                    true,
	"GET /api/v1/ebpf/encrypted-dns":            true,
	"GET /api/v1/ebpf/exehash":                  true,
	"GET /api/v1/ebpf/explain":                  true,
	"GET /api/v1/ebpf/health":                   true,
	"GET /api/v1/ebpf/interfaces":               true,
	"GET /api/v1/ebpf/ipv6":                     true,
	"GET /api/v1/ebpf/kernel-network":           true,
	"GET /api/v1/ebpf/kernel-network/sparkline": true,
	"GET /api/v1/ebpf/l7":                       true,
	"GET /api/v1/ebpf/maps":                     true,
	"GET /api/v1/ebpf/node-isolation":           true,
	"GET /api/v1/ebpf/nsdrift":                  true,
	"GET /api/v1/ebpf/path":                     true,
	"GET /api/v1/ebpf/reasons":                  true,
	"GET /api/v1/ebpf/rules":                    true,
	"GET /api/v1/ebpf/rules/{id}":               true,
	"GET /api/v1/ebpf/rules/{id}/history":       true,
	"GET /api/v1/ebpf/scan-findings":            true,
	"GET /api/v1/ebpf/shield":                   true,
	"GET /api/v1/ebpf/stack-histograms":         true,
	"GET /api/v1/ebpf/summary":                  true,
	"GET /api/v1/ebpf/sysctl-audit":             true,
	"GET /api/v1/ebpf/tcp-events":               true,
	"GET /api/v1/ebpf/tls-fingerprints":         true,
	"GET /api/v1/ebpf/tls-fingerprints/risk":    true,
	"GET /api/v1/ebpf/topology":                 true,
	"GET /api/v1/ebpf/workloads":                true,
	"GET /api/v1/export/audit":                  true,
	"GET /api/v1/export/events":                 true,
	"GET /api/v1/export/status":                 true,
	"GET /api/v1/features":                      true,
	"GET /api/v1/fleet":                         true,
	"GET /api/v1/fleet/clusters":                true,
	"GET /api/v1/fleet/tenants":                 true,
	"GET /api/v1/flows/stream":                  true,
	"GET /api/v1/flows/summary":                 true,
	"GET /api/v1/handoff":                       true,
	"GET /api/v1/incident/bundle":               true,
	"GET /api/v1/incidents":                     true,
	"GET /api/v1/incidents/changes":             true,
	"GET /api/v1/incidents/timeline":            true,
	"GET /api/v1/insights/baseline":             true,
	"GET /api/v1/insights/blast-radius":         true,
	"GET /api/v1/insights/category-deny":        true,
	"GET /api/v1/insights/dependencies":         true,
	"GET /api/v1/insights/destination-risk":     true,
	"GET /api/v1/insights/drift":                true,
	"GET /api/v1/insights/ech-blind":            true,
	"GET /api/v1/insights/exfil":                true,
	"GET /api/v1/insights/experience":           true,
	"GET /api/v1/insights/exposure":             true,
	"GET /api/v1/insights/health-trend":         true,
	"GET /api/v1/insights/identity-drafts":      true,
	"GET /api/v1/insights/kernel-notes":         true,
	"GET /api/v1/insights/lateral":              true,
	"GET /api/v1/insights/microseg":             true,
	"GET /api/v1/insights/new-since-start":      true,
	"GET /api/v1/insights/policy-packs":         true,
	"GET /api/v1/insights/policy-review":        true,
	"GET /api/v1/insights/profiles":             true,
	"GET /api/v1/insights/protocol-downgrades":  true,
	"GET /api/v1/insights/rate-baseline":        true,
	"GET /api/v1/insights/rate-drift":           true,
	"GET /api/v1/insights/rates":                true,
	"GET /api/v1/insights/recommendations":      true,
	"GET /api/v1/insights/red":                  true,
	"GET /api/v1/insights/remediations":         true,
	"GET /api/v1/insights/shadow-saas":          true,
	"GET /api/v1/insights/summary":              true,
	"GET /api/v1/insights/traces":               true,
	"GET /api/v1/insights/workload-events":      true,
	"GET /api/v1/insights/zero-trust":           true,
	"GET /api/v1/intel/dns-hits":                true,
	"GET /api/v1/intel/feed":                    true,
	"GET /api/v1/intel/history":                 true,
	"GET /api/v1/intel/hits":                    true,
	"GET /api/v1/l7/sampled":                    true,
	"GET /api/v1/l7/tls":                        true,
	"GET /api/v1/lease":                         true,
	"GET /api/v1/listen-queues":                 true,
	"GET /api/v1/netdiag":                       true,
	"GET /api/v1/netdiag/explain":               true,
	"GET /api/v1/tuning":                        true,
	"GET /api/v1/metrics/alerts":                true,
	"GET /api/v1/metrics/anomalies":             true,
	"GET /api/v1/metrics/contexts":              true,
	"GET /api/v1/metrics/data":                  true,
	"GET /api/v1/metrics/evidence":              true,
	"GET /api/v1/metrics/exporters":             true,
	"GET /api/v1/metrics/fleet":                 true,
	"GET /api/v1/metrics/nodes":                 true,
	"GET /api/v1/metrics/stream":                true,
	"GET /api/v1/metrics/summary":               true,
	"GET /api/v1/namespaces/heat":               true,
	"GET /api/v1/netlink":                       true,
	"GET /api/v1/netlink/findings":              true,
	"GET /api/v1/node-resources":                true,
	"GET /api/v1/playbooks":                     true,
	"GET /api/v1/policies/gitops/status":        true,
	"GET /api/v1/policies/history/export":       true,
	"GET /api/v1/ports":                         true,
	"GET /api/v1/protocols":                     true,
	"GET /api/v1/report":                        true,
	"GET /api/v1/report/prevention":             true,
	"GET /api/v1/scorecard":                     true,
	"GET /api/v1/security/floods":               true,
	"GET /api/v1/security/incidents":            true,
	"GET /api/v1/security/optimizer":            true,
	"GET /api/v1/slo":                           true,
	"GET /api/v1/status":                        true,
	"GET /api/v1/talkers":                       true,
}

// scopeClass names the single scope class of a registered route.
func scopeClass(t *testing.T, pat string) string {
	t.Helper()
	method, _, _ := strings.Cut(pat, " ")
	var classes []string
	add := func(ok bool, name string) {
		if ok {
			classes = append(classes, name)
		}
	}
	add(openRoutes[pat], "open")
	add(agentRoutes(t)[pat], "agent")
	add(adminOnly[pat], "admin-only")
	add(operatorGET[pat], "capture-read")
	add(scopeFilteredGET[pat], "filtered")
	add(scopeNeutralGET[pat], "neutral")
	add(scopeClosedGET[pat], "closed-read")
	add(method != "GET" && viewerPOST[pat] && !viewerPOSTUnscoped[pat], "compute-post")
	add(method != "GET" && viewerPOSTUnscoped[pat], "closed-compute-post")
	add(method != "GET" && !openRoutes[pat] && !agentRoutes(t)[pat] && !viewerPOST[pat] && !adminOnly[pat], "mutation")
	if len(classes) != 1 {
		t.Errorf("%s has scope classes %v, want exactly one (classify it in rbac.go or scopeClosedGET)", pat, classes)
		return ""
	}
	return classes[0]
}

// A route added without a decision about scoped callers fails here.
func TestEveryRouteHasAScopeClass(t *testing.T) {
	routes := registeredPatterns(t)
	for _, pat := range sortedRoutes(t) {
		scopeClass(t, pat)
	}
	for name, table := range map[string]map[string]bool{"scopeFilteredGET": scopeFilteredGET, "scopeNeutralGET": scopeNeutralGET, "scopeClosedGET": scopeClosedGET} {
		for pat := range table {
			if !routes[pat] {
				t.Errorf("%s lists %q, which is not a registered route", name, pat)
			}
			if method, _, _ := strings.Cut(pat, " "); method != "GET" {
				t.Errorf("%s lists non-read route %q", name, pat)
			}
		}
	}
}

func TestRequiresUnrestrictedFollowsClass(t *testing.T) {
	for _, pat := range sortedRoutes(t) {
		want := true
		switch scopeClass(t, pat) {
		case "open", "agent": // never reach the credential middleware
			continue
		case "filtered", "neutral", "compute-post":
			want = false
		}
		if got := requiresUnrestricted(pat); got != want {
			t.Errorf("requiresUnrestricted(%q) = %v, want %v", pat, got, want)
		}
	}
	// An unregistered or future route is closed.
	for _, pat := range []string{"GET /api/v1/not-yet-classified", "HEAD /api/v1/not-yet-classified", "POST /api/v1/not-yet-classified"} {
		if !requiresUnrestricted(pat) {
			t.Errorf("%s is open to scoped callers", pat)
		}
	}
}

const scopedRefusal = "scoped credentials cannot use this endpoint"

// Every closed read refuses every kind of scoped credential, any role.
func TestScopedCredentialsCannotUseClosedReadRoutes(t *testing.T) {
	e := newScopeEnv(t)
	addServiceCred(t, e, "team-a-viewer", oidcauth.RoleViewer, []string{"team-a"}, nil, nil)
	addServiceCred(t, e, "team-a-admin", oidcauth.RoleAdmin, []string{"team-a"}, nil, nil)
	keys := append([]string{"team-a-viewer", "team-a-admin"}, scopedKeys...)
	checked := 0
	for _, pat := range sortedRoutes(t) {
		class := scopeClass(t, pat)
		if class != "closed-read" && class != "admin-only" && class != "capture-read" {
			continue
		}
		if method, _, _ := strings.Cut(pat, " "); method != "GET" {
			continue
		}
		method, path := concreteRoute(pat)
		for _, key := range keys {
			checked++
			if rec := e.do(method, path, key, "", nil); rec.Code != http.StatusForbidden {
				t.Errorf("%s: %s answered %d, want 403", key, pat, rec.Code)
			}
		}
	}
	if checked < 100 {
		t.Fatalf("only %d scoped reads checked", checked)
	}
}

// Filtered reads and whoami reach their handler for a scoped caller.
func TestScopedCredentialsReachFilteredReadRoutes(t *testing.T) {
	e := newScopeEnv(t)
	recordingKube(t, e)
	for _, pat := range sortedRoutes(t) {
		if class := scopeClass(t, pat); class != "filtered" && class != "neutral" {
			continue
		}
		method, path := concreteRoute(pat)
		path = strings.Replace(path, "/workloads/1/1/1", "/workloads/pod/team-a/p-team-a", 1)
		if strings.Contains(path, "?") {
			t.Fatalf("unexpected query in %s", path)
		}
		sep := "?"
		if pat == "GET /api/v1/policies" || pat == "GET /api/v1/policies/history" {
			path += sep + "namespace=team-a"
		}
		for _, key := range []string{"team-a", "home-cluster", "acme-tenant"} {
			rec := e.do(method, path, key, "", nil)
			if rec.Code == http.StatusForbidden && strings.Contains(rec.Body.String(), scopedRefusal) {
				t.Errorf("%s: %s refused by the route class: %s", key, pat, rec.Body)
			}
			if rec.Code == http.StatusUnauthorized {
				t.Errorf("%s: %s answered 401", key, pat)
			}
		}
	}
}

// A cluster or tenant scope that excludes this controller leaves nothing to
// read, on every route except whoami.
func TestOutOfScopeClusterAndTenantRefusedOnFilteredReads(t *testing.T) {
	e := newScopeEnv(t)
	recordingKube(t, e)
	for _, pat := range sortedRoutes(t) {
		if scopeClass(t, pat) != "filtered" || handlerChecksController[pat] {
			continue
		}
		method, path := concreteRoute(pat)
		path = strings.Replace(path, "/workloads/1/1/1", "/workloads/pod/team-a/p-team-a", 1)
		for _, key := range []string{"other-cluster", "other-tenant"} {
			if rec := e.do(method, path, key, "", nil); rec.Code != http.StatusForbidden {
				t.Errorf("%s: %s answered %d, want 403", key, pat, rec.Code)
			}
		}
	}
}

// whoami stays available to scoped callers so a client can tell it is scoped
// and read-only: this is what the macOS app uses to disable its controls.
func TestScopedWhoamiReportsScope(t *testing.T) {
	e := newScopeEnv(t)
	for _, key := range append([]string{"fleet"}, scopedKeys...) {
		rec := e.do("GET", "/api/v1/whoami", key, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: whoami %d %s", key, rec.Code, rec.Body)
		}
		var out struct {
			Scoped bool
			Role   string
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.Scoped != (key != "fleet") || out.Role != "operator" {
			t.Errorf("%s: whoami %s", key, rec.Body)
		}
	}
}

// The agent-or-API config read and the metrics scrape take a credential
// without going through the route table; scoped ones are refused there too.
func TestScopedCredentialsRefusedOnSharedAuthPaths(t *testing.T) {
	e := newScopeEnv(t)
	e.srv.metricsToken = "scrape-token"
	e.h = e.srv.Handler()
	for _, key := range scopedKeys {
		if rec := e.do("GET", "/api/v1/ebpf/config", key, "", nil); rec.Code != http.StatusForbidden {
			t.Errorf("%s: ebpf/config %d, want 403", key, rec.Code)
		}
		if rec := e.do("GET", "/metrics", key, "", nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: /metrics %d, want 401", key, rec.Code)
		}
	}
	if rec := e.do("GET", "/api/v1/ebpf/config", "fleet", "", nil); rec.Code != http.StatusOK {
		t.Errorf("unscoped ebpf/config %d", rec.Code)
	}
	if rec := e.do("GET", "/api/v1/ebpf/config", "", "", map[string]string{"X-Netra-Agent-Key": "agent-key"}); rec.Code != http.StatusOK {
		t.Errorf("agent ebpf/config %d", rec.Code)
	}
	if rec := e.do("GET", "/metrics", "fleet", "", nil); rec.Code != http.StatusOK {
		t.Errorf("unscoped /metrics %d", rec.Code)
	}
	if rec := e.do("GET", "/metrics", "scrape-token", "", nil); rec.Code != http.StatusOK {
		t.Errorf("token /metrics %d", rec.Code)
	}
}
