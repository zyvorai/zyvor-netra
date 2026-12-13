// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/zyvorai/netra/internal/oidcauth"
)

func addServiceCred(t *testing.T, e *authEnv, key string, role oidcauth.Role, ns, clusters, tenants []string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(key), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.serviceCreds = append(e.srv.serviceCreds, serviceCred{ID: key, Role: role, Hash: hash, Namespaces: ns, Clusters: clusters, Tenants: tenants})
}

func mutatingRoutes(t *testing.T) []string {
	var out []string
	for _, pat := range sortedRoutes(t) {
		method, _, _ := strings.Cut(pat, " ")
		if method == "GET" || openRoutes[pat] || agentRoutes(t)[pat] || viewerPOST[pat] {
			continue
		}
		out = append(out, pat)
	}
	if len(out) == 0 {
		t.Fatal("no mutating routes parsed")
	}
	return out
}

// No scoped credential, on any dimension or role, may reach a state-changing
// handler: none of them narrows its effect to the caller's scope.
func TestScopedCredentialsCannotUseAnyMutatingRoute(t *testing.T) {
	t.Setenv("NETRA_CLUSTER_NAME", "home")
	t.Setenv("NETRA_CLUSTER_TENANT", "acme")
	e := newAuthEnv(t, false)
	ns, cl, tn := []string{"team-a"}, []string{"home"}, []string{"acme"}
	addServiceCred(t, e, "ns-operator", oidcauth.RoleOperator, ns, nil, nil)
	addServiceCred(t, e, "cluster-operator", oidcauth.RoleOperator, nil, cl, nil)
	addServiceCred(t, e, "tenant-operator", oidcauth.RoleOperator, nil, nil, tn)
	addServiceCred(t, e, "ns-admin", oidcauth.RoleAdmin, ns, nil, nil)
	before := e.srv.store.Config().Revision
	for _, key := range []string{"ns-operator", "cluster-operator", "tenant-operator", "ns-admin"} {
		for _, pat := range mutatingRoutes(t) {
			method, path := concreteRoute(pat)
			if rec := e.do(method, path, key, "{}", nil); rec.Code != http.StatusForbidden {
				t.Errorf("%s: %s answered %d, want 403", key, pat, rec.Code)
			}
		}
	}
	if after := e.srv.store.Config().Revision; after != before {
		t.Fatalf("config revision moved %d -> %d", before, after)
	}
}

// The restriction is about scope only: an unscoped operator still reaches
// every mutating route that is not admin-only.
func TestScopedRestrictionLeavesUnscopedOperatorAlone(t *testing.T) {
	e := newAuthEnv(t, false)
	addServiceCred(t, e, "fleet-operator", oidcauth.RoleOperator, nil, nil, nil)
	for _, pat := range mutatingRoutes(t) {
		if adminOnly[pat] {
			continue
		}
		method, path := concreteRoute(pat)
		// Not passed(): a disabled feature answers 503 after authorization.
		if rec := e.do(method, path, "fleet-operator", "{}", nil); rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
			t.Errorf("unscoped operator refused on %s: %d %s", pat, rec.Code, rec.Body)
		}
	}
}

func TestScopedCredentialsKeepFilteredReadsAndComputePOSTs(t *testing.T) {
	e := newAuthEnv(t, false)
	addServiceCred(t, e, "ns-viewer", oidcauth.RoleViewer, []string{"team-a"}, nil, nil)
	for pat := range viewerPOST {
		if viewerPOSTUnscoped[pat] {
			continue
		}
		if requiresUnrestricted(pat) {
			t.Errorf("compute-only %s closed to scoped callers", pat)
		}
	}
	file, _ := json.Marshal(map[string]string{"file": dsText("deny cidr 203.0.113.0/24 egress")})
	// denysets/plan previews against every namespace's counters, so it is closed
	// to scoped callers (see TestScopedViewerCannotProbeOtherNamespacesWithDenysetPlan).
	if rec := e.do("POST", "/api/v1/ebpf/denysets/plan", "ns-viewer", string(file), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped plan: %d %s, want 403", rec.Code, rec.Body)
	}
	if rec := e.do("POST", "/api/v1/policies/plan", "ns-viewer", "{}", nil); rec.Code == http.StatusForbidden {
		t.Fatalf("scoped compute-only policies/plan closed: %d %s", rec.Code, rec.Body)
	}
	// Leases are not bound to a namespace, so reading them is closed to scoped callers.
	if rec := e.do("GET", "/api/v1/ebpf/deny-leases", "ns-viewer", "", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped lease read: %d %s", rec.Code, rec.Body)
	}
}

// A scoped operator holding a valid receipt, plan hash and risk confirmation
// still cannot apply a denyset, and the refusal does not burn the receipt.
func TestScopedOperatorCannotApplyDenyset(t *testing.T) {
	t.Setenv("NETRA_PROTECTED_DESTINATIONS", "")
	e := newAuthEnv(t, false)
	addServiceCred(t, e, "ns-operator", oidcauth.RoleOperator, []string{"team-a"}, nil, nil)
	addServiceCred(t, e, "fleet-operator", oidcauth.RoleOperator, nil, nil, nil)
	text := dsText("deny cidr 203.0.113.0/24 egress")
	body, _ := json.Marshal(map[string]string{"file": text})
	rec := e.do("POST", "/api/v1/ebpf/denysets/plan", "fleet-operator", string(body), nil)
	var plan struct {
		PlanHash, Risk string
		Receipt        struct{ Token string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil || plan.Receipt.Token == "" {
		t.Fatalf("plan: %d %s", rec.Code, rec.Body)
	}
	body, _ = json.Marshal(map[string]string{"file": text, "planHash": plan.PlanHash})
	hdr := map[string]string{"X-Netra-Plan-Token": plan.Receipt.Token, "X-Netra-Confirm-Risk": plan.Risk}
	if rec = e.do("POST", "/api/v1/ebpf/denysets/apply", "ns-operator", string(body), hdr); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped apply: %d %s", rec.Code, rec.Body)
	}
	if got := e.srv.store.Config().BlockedCIDRs; len(got) != 0 || len(e.srv.store.DenyLeases("")) != 0 {
		t.Fatalf("scoped apply changed state: %+v", got)
	}
	if rec = e.do("POST", "/api/v1/ebpf/denysets/apply", "fleet-operator", string(body), hdr); rec.Code != http.StatusOK {
		t.Fatalf("unscoped apply: %d %s", rec.Code, rec.Body)
	}
}

// The same rule holds for scopes that arrive in OIDC claims.
func TestScopedOIDCOperatorCannotMutate(t *testing.T) {
	e := newAuthEnv(t, false)
	v, err := oidcauth.New(oidcauth.Config{Issuer: e.idp.URL, Audience: testAud, AllowInsecureHTTP: true, NamespacesClaim: "ns", Logger: e.srv.log})
	if err != nil {
		t.Fatal(err)
	}
	e.srv.WithOIDC(v)
	tok := e.idp.token(t, func(c jwt.MapClaims) { c["roles"], c["ns"] = []string{"operator"}, []string{"team-a"} })
	if rec := e.do("POST", "/api/v1/ebpf/deny", tok, `{"ip":"198.51.100.7"}`, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped OIDC deny: %d %s", rec.Code, rec.Body)
	}
	tok = e.idp.token(t, func(c jwt.MapClaims) { c["roles"] = []string{"operator"} })
	if rec := e.do("POST", "/api/v1/ebpf/deny", tok, `{"ip":"198.51.100.7"}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("unscoped OIDC deny: %d %s", rec.Code, rec.Body)
	}
}
