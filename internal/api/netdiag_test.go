// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/netdiag"
	"github.com/zyvorai/netra/internal/store"
)

func TestNetDiagEndpoint(t *testing.T) {
	st := store.New()
	now := time.Now().UTC()
	for i, fails := range []uint64{10, 30} {
		at := now.Add(time.Duration(i-1) * time.Minute)
		st.Report(models.AgentReport{Node: "n1", ObservedAt: at, Tuning: &models.TuningSnapshot{}, NetDiag: &models.NetDiagSnapshot{Counters: map[string]uint64{"Ip.ReasmFails": fails}}})
	}
	s := &Server{store: st, agentStaleAfter: time.Hour}
	get := func(q string) (int, netdiag.Report) {
		rec := httptest.NewRecorder()
		s.networkDiagnostics(rec, httptest.NewRequest(http.MethodGet, "/api/v1/netdiag"+q, nil))
		var out netdiag.Report
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	code, out := get("?window=5m")
	if code != 200 || len(out.Nodes) != 1 || len(out.Nodes[0].Findings) != 1 || out.Nodes[0].Findings[0].ID != "reassembly-failures" {
		t.Fatalf("%d %+v", code, out)
	}
	if len(out.ClusterUnknown) != 1 {
		t.Fatalf("without a Kubernetes API the cluster check is unknown: %+v", out.ClusterUnknown)
	}
	if _, out := get("?node=other"); len(out.Nodes) != 0 {
		t.Fatalf("node filter: %+v", out.Nodes)
	}
	if code, _ := get("?window=2h"); code != 400 {
		t.Fatalf("long window: %d", code)
	}
}
