// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/faultexplain"
	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/store"
)

func explainGet(t *testing.T, s *Server, query string) faultexplain.Report {
	t.Helper()
	w := httptest.NewRecorder()
	s.explainNetworkFaults(w, httptest.NewRequest(http.MethodGet, "/api/v1/netdiag/explain"+query, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var r faultexplain.Report
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestExplainNetworkFaultsModelIsOptIn(t *testing.T) {
	var calls int
	var sent string
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		b, _ := io.ReadAll(r.Body)
		sent = string(b)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"Check the clock first."}}]}`))
	}))
	defer model.Close()
	t.Setenv("NETRA_AI_API_KEY", "k")
	t.Setenv("NETRA_AI_BASE_URL", model.URL)
	t.Setenv(explainFaultsEnv, "")

	s := &Server{store: store.New(), agentStaleAfter: time.Minute}
	s.store.Report(models.AgentReport{Node: "private-node", ObservedAt: time.Now(), NetDiag: &models.NetDiagSnapshot{Clock: &models.NetDiagClock{}}})

	// A key alone does not send findings anywhere.
	r := explainGet(t, s, "?rewrite=true")
	if calls != 0 || r.RewriteAvailable || r.Narrative != "" || r.NarrativeError == "" || len(r.Explanations) != 1 {
		t.Fatalf("calls=%d %+v", calls, r)
	}
	t.Setenv(explainFaultsEnv, "true")
	if r = explainGet(t, s, ""); calls != 0 || !r.RewriteAvailable {
		t.Fatalf("a plain read called the model: calls=%d %+v", calls, r)
	}
	r = explainGet(t, s, "?rewrite=true")
	if calls != 1 || r.Narrative != "Check the clock first." || r.Explanations[0].ID != "clock-unsynchronised" {
		t.Fatalf("calls=%d %+v", calls, r)
	}
	if strings.Contains(sent, "private-node") {
		t.Errorf("node name sent: %s", sent)
	}
}
