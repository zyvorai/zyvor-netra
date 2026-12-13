// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/oidcauth"
)

// denysets/plan previews each rule against the counters of every agent in
// every namespace, so a viewer scoped to team-a could learn that team-b talks
// to a given address (hit count, packets, bytes) by planning a rule for it.
func TestScopedViewerCannotProbeOtherNamespacesWithDenysetPlan(t *testing.T) {
	t.Setenv("NETRA_PROTECTED_DESTINATIONS", "")
	e := newAuthEnv(t, false)
	e.srv.store.Report(models.AgentReport{Node: "n1", ObservedAt: time.Now(), Stats: []models.DestinationStat{
		{DestinationIP: "203.0.113.9", Port: 443, Protocol: "TCP", Direction: "egress", Packets: 77, Bytes: 7700, Namespace: "team-b", Pod: "secret-db"},
	}})
	addServiceCred(t, e, "ns-viewer", oidcauth.RoleViewer, []string{"team-a"}, nil, nil)
	addServiceCred(t, e, "all-viewer", oidcauth.RoleViewer, nil, nil, nil)
	body, _ := json.Marshal(map[string]string{"file": dsText("deny ip 203.0.113.9 egress")})
	rec := e.do("POST", "/api/v1/ebpf/denysets/plan", "ns-viewer", string(body), nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("team-a viewer planning a rule over team-b traffic: %d %s, want 403", rec.Code, rec.Body)
	}
	rec = e.do("POST", "/api/v1/ebpf/denysets/plan", "all-viewer", string(body), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("unscoped viewer: %d %s", rec.Code, rec.Body)
	}
}
