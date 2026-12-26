// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/netdiag"
)

// networkDiagnostics serves GET /api/v1/netdiag?window=5m&node=NAME. Read-only:
// the commands in the answer are text for the operator
// (docs/network-diagnostics.md).
func (s *Server) networkDiagnostics(w http.ResponseWriter, r *http.Request) {
	window := 5 * time.Minute
	if raw := strings.TrimSpace(r.URL.Query().Get("window")); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed < 30*time.Second || parsed > time.Hour {
			errorJSON(w, http.StatusBadRequest, "window must be a duration from 30s to 1h")
			return
		}
		window = parsed
	}
	agents := s.store.AgentStatuses(time.Now(), s.agentStaleAfter)
	if node := r.URL.Query().Get("node"); node != "" {
		agents = slices.DeleteFunc(agents, func(a models.AgentStatus) bool { return a.Node != node })
	}
	writeJSON(w, http.StatusOK, netdiag.Build(agents, func(node string) []models.TuningSample {
		return s.store.TuningSamples(node, window)
	}))
}
