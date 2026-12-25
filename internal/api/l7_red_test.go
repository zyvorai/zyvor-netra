// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/l7sample"
	"github.com/zyvorai/netra/internal/models"
)

func redAgent(node string, scale float64, rows ...models.L7ServiceRED) models.AgentStatus {
	return models.AgentStatus{AgentReport: models.AgentReport{Node: node, L7Sample: &models.L7SampleSummary{Attached: true, ScaleFactor: scale, WindowSeconds: 10, Services: rows}}}
}

func TestL7REDMergesNodesAndScales(t *testing.T) {
	lat := make([]uint64, len(l7sample.LatencyBoundsUS)+1)
	lat[3], lat[6] = 9, 1 // nine at <=5ms, one at <=50ms
	row := models.L7ServiceRED{Namespace: "shop", WorkloadKind: "ReplicaSet", WorkloadName: "api-6c4b4dfd7c", Protocol: "http1", Port: 80, Role: "served", Requests: 100, Responses: 50, Errors: 5, LatencyBuckets: lat}
	v := buildL7RED([]models.AgentStatus{redAgent("a", 3, row), redAgent("b", 1, row), {AgentReport: models.AgentReport{Node: "off"}}}, "served", "")
	if v.Reporting != 2 || v.NotReporting != 1 || len(v.Services) != 1 {
		t.Fatalf("view = %+v", v)
	}
	s := v.Services[0]
	if s.Workload != "Deployment/api" || s.Requests != 200 || s.SampledRate != 20 || s.EstimatedRate != 40 || s.ErrorRatio != 0.1 {
		t.Fatalf("row = %+v", s)
	}
	if s.LatencySamples != 20 || s.P50MS != 5 || s.P99MS != 50 || len(s.Partial) != 1 || s.Partial[0] != "sampled" {
		t.Fatalf("latency = %+v", s)
	}
	if got := buildL7RED([]models.AgentStatus{redAgent("a", 1, row)}, "issued", ""); len(got.Services) != 0 {
		t.Fatalf("role filter kept %+v", got.Services)
	}
}

func TestL7REDMetricsAreCapped(t *testing.T) {
	var rows []models.L7ServiceRED
	for _, n := range []string{"a", "b", "c"} {
		rows = append(rows, models.L7ServiceRED{Namespace: "ns", WorkloadKind: "Deployment", WorkloadName: n, Protocol: "redis", Port: 6379, Role: "served", Requests: 1})
	}
	rec := httptest.NewRecorder()
	writeL7REDMetrics(rec, []models.AgentStatus{redAgent("n", 1, rows...)}, 2)
	out := rec.Body.String()
	if got := strings.Count(out, "netra_service_red_sampled_request_rate{"); got != 2 {
		t.Fatalf("%d series, want 2:\n%s", got, out)
	}
	if !strings.Contains(out, "netra_service_red_services_omitted 1") || strings.Contains(out, "netra_service_red_error_ratio{") {
		t.Fatalf("unexpected exposition:\n%s", out)
	}
}
