// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package experience

import (
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func TestBuildDegradedWorkload(t *testing.T) {
	agents := []models.AgentStatus{{
		AgentReport: models.AgentReport{
			Node: "n1",
			ConnectLatency: []models.ConnectLatencyStat{{
				Namespace: "prod", Pod: "api-1", WorkloadName: "api",
				Established: 10, TotalLatencyUS: 6_000_000, MaxLatencyUS: 900_000,
			}},
			TCPHealth: []models.TCPHealthStat{{
				Namespace: "prod", Pod: "api-1", WorkloadName: "api",
				Retransmissions: 200, RTOs: 30,
			}},
			DNSHealth: []models.DNSHealthStat{{
				Namespace: "prod", Pod: "api-1", WorkloadName: "api",
				Queries: 100, Failures: 40,
			}},
		},
	}}
	res := Build(agents, 50)
	if res.Count != 1 || res.Workloads[0].Score >= 60 {
		t.Fatalf("%+v", res)
	}
	if res.Degraded < 1 {
		t.Fatalf("expected degraded: %+v", res)
	}
}

func TestBuildReportsDNSLatencyBesideConnectLatency(t *testing.T) {
	agents := []models.AgentStatus{{
		AgentReport: models.AgentReport{
			Node: "n1",
			ConnectLatency: []models.ConnectLatencyStat{{
				Namespace: "prod", Pod: "api-1", WorkloadName: "api",
				Established: 4, TotalLatencyUS: 40_000, MaxLatencyUS: 20_000,
			}},
			DNSHealth: []models.DNSHealthStat{
				{Namespace: "prod", Pod: "api-1", WorkloadName: "api", Queries: 12, Responses: 10, Failures: 2, TotalLatencyUS: 500_000, MaxLatencyUS: 180_000},
				{Namespace: "prod", Pod: "api-1", WorkloadName: "api", Queries: 8, Responses: 8, TotalLatencyUS: 300_000, MaxLatencyUS: 90_000},
			},
		},
	}}
	res := Build(agents, 50)
	if res.Count != 1 {
		t.Fatalf("%+v", res)
	}
	w := res.Workloads[0]
	// 800,000 us over 18 answered lookups; the 2 unanswered queries must not dilute it.
	if w.AvgDNSUS != 44_444 || w.MaxDNSUS != 180_000 {
		t.Fatalf("dns avg/max = %d/%d", w.AvgDNSUS, w.MaxDNSUS)
	}
	if w.AvgConnectUS != 10_000 || w.MaxConnectUS != 20_000 {
		t.Fatalf("connect avg/max = %d/%d", w.AvgConnectUS, w.MaxConnectUS)
	}
}

func TestBuildNoDNSAnswersLeavesLatencyUnset(t *testing.T) {
	agents := []models.AgentStatus{{
		AgentReport: models.AgentReport{
			Node:      "n1",
			DNSHealth: []models.DNSHealthStat{{Namespace: "prod", Pod: "api-1", WorkloadName: "api", Queries: 5, Failures: 5}},
		},
	}}
	w := Build(agents, 50).Workloads[0]
	if w.AvgDNSUS != 0 || w.MaxDNSUS != 0 {
		t.Fatalf("expected no latency without answers: %+v", w)
	}
}

func TestDNSLatencyDoesNotChangeTheScore(t *testing.T) {
	base := WorkloadScore{AvgConnectUS: 20_000}
	slowDNS := base
	slowDNS.AvgDNSUS, slowDNS.MaxDNSUS = 900_000, 2_000_000
	s1, sev1, sig1 := score(base)
	s2, sev2, sig2 := score(slowDNS)
	if s1 != s2 || sev1 != sev2 || len(sig1) != len(sig2) {
		t.Fatalf("DNS latency is display-only: %d/%s/%v vs %d/%s/%v", s1, sev1, sig1, s2, sev2, sig2)
	}
}
