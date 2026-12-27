// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"context"
	"fmt"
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
	window, ok := diagnosticsWindow(w, r)
	if !ok {
		return
	}
	report, _ := s.netDiagReport(r, window)
	writeJSON(w, http.StatusOK, report)
}

// diagnosticsWindow reads ?window=, answering 400 itself when it is invalid.
func diagnosticsWindow(w http.ResponseWriter, r *http.Request) (time.Duration, bool) {
	window := 5 * time.Minute
	if raw := strings.TrimSpace(r.URL.Query().Get("window")); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed < 30*time.Second || parsed > time.Hour {
			errorJSON(w, http.StatusBadRequest, "window must be a duration from 30s to 1h")
			return 0, false
		}
		window = parsed
	}
	return window, true
}

// netDiagReport also returns the agents it evaluated, narrowed by ?node=.
func (s *Server) netDiagReport(r *http.Request, window time.Duration) (netdiag.Report, []models.AgentStatus) {
	agents := s.store.AgentStatuses(time.Now(), s.agentStaleAfter)
	node := r.URL.Query().Get("node")
	if node != "" {
		agents = slices.DeleteFunc(agents, func(a models.AgentStatus) bool { return a.Node != node })
	}
	report := netdiag.Build(agents, func(node string) []models.TuningSample {
		return s.store.TuningSamples(node, window)
	})
	// Cluster-wide checks are left out when one node was asked for.
	if node == "" {
		s.clusterDiagnostics(r.Context(), &report)
	}
	return report, agents
}

func (s *Server) clusterDiagnostics(ctx context.Context, report *netdiag.Report) {
	unknown := func(why string) {
		report.ClusterUnknown = append(report.ClusterUnknown, "services without endpoints ("+why+")")
	}
	if s.kube == nil {
		unknown("no Kubernetes API")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	services, err := s.kube.ListServices(ctx, "")
	if err != nil {
		unknown("services could not be listed")
		return
	}
	pods, err := s.kube.ListPods(ctx, "")
	if err != nil {
		unknown("pods could not be listed")
		return
	}
	found, more := netdiag.ServicesWithoutEndpoints(services, pods)
	report.Cluster = append(report.Cluster, found...)
	if more > 0 {
		report.ClusterUnknown = append(report.ClusterUnknown, fmt.Sprintf("%d more services without endpoints not listed", more))
	}
}
