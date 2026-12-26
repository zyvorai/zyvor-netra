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
	"github.com/zyvorai/netra/internal/store"
	"github.com/zyvorai/netra/internal/tuning"
)

func TestTuningEndpoint(t *testing.T) {
	st := store.New()
	now := time.Now().UTC()
	for i, errs := range []uint64{10, 510} {
		st.Report(models.AgentReport{Node: "n1", ObservedAt: now.Add(time.Duration(i-1) * time.Minute), Tuning: &models.TuningSnapshot{
			Sysctls:  map[string]string{"net.core.rmem_max": "212992"},
			Counters: map[string]uint64{"Udp.RcvbufErrors": errs},
		}})
	}
	s := &Server{store: st, agentStaleAfter: time.Hour}
	get := func(q string) (int, tuning.Report) {
		rec := httptest.NewRecorder()
		s.tuningAdvisor(rec, httptest.NewRequest(http.MethodGet, "/api/v1/tuning"+q, nil))
		var out tuning.Report
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	code, out := get("?window=5m")
	if code != 200 || len(out.Nodes) != 1 || len(out.Nodes[0].Suggestions) != 1 || out.Nodes[0].Suggestions[0].ID != "rmem-max" || out.Nodes[0].WindowSeconds != 60 {
		t.Fatalf("%d %+v", code, out)
	}
	if _, out := get("?node=other"); len(out.Nodes) != 0 {
		t.Fatalf("node filter: %+v", out.Nodes)
	}
	if code, _ := get("?window=1s"); code != 400 {
		t.Fatalf("short window: %d", code)
	}
}
