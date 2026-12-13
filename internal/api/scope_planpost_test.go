// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/zyvorai/netra/internal/oidcauth"
)

// default-deny/plan matches the selector against every pod in the cluster, so
// a namespace-scoped viewer could count another namespace's workloads and see
// whether allow rules cover them.
func TestScopedViewerCannotProbeOtherNamespacesWithDefaultDenyPlan(t *testing.T) {
	e := newAuthEnv(t, false)
	recordingKube(t, e)
	addServiceCred(t, e, "ns-viewer", oidcauth.RoleViewer, []string{"team-a"}, nil, nil)
	addServiceCred(t, e, "all-viewer", oidcauth.RoleViewer, nil, nil, nil)
	body := `{"selector":{"namespace":"team-b"},"enabled":true}`
	const path = "/api/v1/ebpf/netpol/default-deny/plan?allowNoRules=true"
	rec := e.do("POST", path, "ns-viewer", body, nil)
	if rec.Code != http.StatusForbidden {
		var out struct{ MatchedWorkloads int }
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		t.Fatalf("team-a viewer probing team-b: %d %s (matchedWorkloads=%d), want 403", rec.Code, rec.Body, out.MatchedWorkloads)
	}
	if rec := e.do("POST", path, "all-viewer", body, nil); rec.Code != http.StatusOK {
		t.Fatalf("unscoped viewer: %d %s", rec.Code, rec.Body)
	}
}

// policies/simulate evaluates every observed edge of every workload whose
// labels match the candidate's selector, in any namespace, and returns the
// source and target names.
func TestScopedViewerCannotSimulatePolicyAcrossNamespaces(t *testing.T) {
	e := newAuthEnv(t, false)
	addServiceCred(t, e, "ns-viewer", oidcauth.RoleViewer, []string{"team-a"}, nil, nil)
	body := `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"p","namespace":"team-a"},"spec":{"endpointSelector":{"matchLabels":{"app":"x"}},"egress":[]}}`
	if rec := e.do("POST", "/api/v1/policies/simulate", "ns-viewer", body, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped viewer simulate: %d %s, want 403", rec.Code, rec.Body)
	}
}
