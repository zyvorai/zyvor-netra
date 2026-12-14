// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/metricalert"
)

// Silencing or acknowledging an alert hides a signal from the people watching
// it, so who did it and when belongs in the audit log with every other
// operator action, not only on the silence record (which a delete erases).
func TestMetricAlertSilenceAndAckAreAudited(t *testing.T) {
	s, _ := metricsTestServer(t)
	eng, err := metricalert.New(metricalert.Options{
		Rules:   []metricalert.Rule{{Name: "cpu_hot", Context: "system.cpu", Lookup: "average -30s", Every: "1s", Warn: "$this > 10", Units: "%"}},
		Sources: s.metricsHub.Sources,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.WithMetricAlerts(eng)
	h := s.Handler()
	now := time.Now().Unix()
	if _, err := s.metricsHub.Ingest(cpuBatch("n1", now-60, now)); err != nil {
		t.Fatal(err)
	}
	eng.Evaluate(time.Unix(now, 0))
	_, body := authedGet(t, h, "/api/v1/metrics/alerts")
	id := body["active"].([]any)[0].(map[string]any)["id"].(string)

	if rr := authedDo(t, h, http.MethodPost, "/api/v1/metrics/alerts/"+id+"/ack", ""); rr.Code != http.StatusOK {
		t.Fatalf("ack %d", rr.Code)
	}
	rr := authedDo(t, h, http.MethodPost, "/api/v1/metrics/alerts/silences", `{"rule":"cpu_*","duration":"2h"}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("silence %d", rr.Code)
	}
	var sil metricalert.Silence
	_ = json.Unmarshal(rr.Body.Bytes(), &sil)
	if rr := authedDo(t, h, http.MethodDelete, "/api/v1/metrics/alerts/silences/"+sil.ID, ""); rr.Code != http.StatusNoContent {
		t.Fatalf("unsilence %d", rr.Code)
	}
	seen := map[string]string{}
	for _, e := range s.store.Audit(0) {
		seen[e.Action] = e.Actor + " " + e.Target
	}
	for action, target := range map[string]string{
		"metrics.alert.ack":      id,
		"metrics.silence.create": sil.ID,
		"metrics.silence.delete": sil.ID,
	} {
		got, ok := seen[action]
		if !ok {
			t.Errorf("no %q audit event; have %v", action, seen)
			continue
		}
		if got != "apikey "+target {
			t.Errorf("%s: actor/target %q, want %q", action, got, "apikey "+target)
		}
	}
}
