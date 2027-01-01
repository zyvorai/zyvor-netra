// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

// A capture on a node with nothing to listen on used to answer 200 and record
// nothing.
func TestCaptureStartNeedsAnInterface(t *testing.T) {
	s, h := newCaptureTestServer()
	s.store.Report(models.AgentReport{Node: "old", ObservedAt: time.Now().UTC()})
	s.store.Report(models.AgentReport{Node: "noebpf", ObservedAt: time.Now().UTC(), Capture: &models.CaptureTargets{Interfaces: []string{"ens3"}}})

	for node, want := range map[string]int{"old": http.StatusConflict, "noebpf": http.StatusConflict} {
		rec := doCaptureStart(t, h, node, map[string]any{"protocol": "tcp"})
		if rec.Code != want || !strings.Contains(rec.Body.String(), "record nothing") {
			t.Errorf("%s: %d %s", node, rec.Code, rec.Body.String())
		}
	}
	rec := doCaptureStart(t, h, "noebpf", map[string]any{"protocol": "tcp", "backend": "afpacket"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"interfaces":["ens3"]`) {
		t.Fatalf("afpacket on the uplink: %d %s", rec.Code, rec.Body.String())
	}
	if len(s.store.Captures()) != 1 {
		t.Fatalf("a refused capture must not be recorded: %+v", s.store.Captures())
	}
}
