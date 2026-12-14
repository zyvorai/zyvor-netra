// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package dnsintel

import (
	"testing"

	"github.com/zyvorai/netra/internal/intel"
	"github.com/zyvorai/netra/internal/models"
)

func TestBuildIntelSuffix(t *testing.T) {
	agents := []models.AgentStatus{{
		AgentReport: models.AgentReport{
			DNSHealth: []models.DNSHealthStat{{
				Name: "evil.bad.example", Queries: 3, Namespace: "ns", Pod: "p",
			}},
		},
	}}
	res := Build(agents, []intel.Entry{{Type: "dns", Value: "bad.example"}}, 20)
	if res.Intel != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestLooksDGA(t *testing.T) {
	if !looksDGA("xqjvzrmtplkwnbhd.example.com") {
		t.Fatal("expected dga")
	}
	if looksDGA("api.github.com") {
		t.Fatal("github should not look dga")
	}
}

// When more hits exist than the limit, the cut must keep the most severe, not
// whichever agent happened to be read first.
func TestLimitKeepsIntelHitsOverEarlierHeuristics(t *testing.T) {
	var noisy []models.DNSHealthStat
	for i := 0; i < 30; i++ {
		noisy = append(noisy, models.DNSHealthStat{Name: "nx" + string(rune('a'+i)) + ".example.org", Queries: 10, Failures: 10, Namespace: "ns", Pod: "p"})
	}
	agents := []models.AgentStatus{
		{AgentReport: models.AgentReport{Node: "n1", DNSHealth: noisy}},
		{AgentReport: models.AgentReport{Node: "n2", DNSHealth: []models.DNSHealthStat{{Name: "c2.bad.example", Queries: 3, Namespace: "ns", Pod: "q"}}}},
	}
	res := Build(agents, []intel.Entry{{Type: "dns", Value: "bad.example"}}, 5)
	if res.Count != 5 || !res.Capped {
		t.Fatalf("count=%d capped=%v", res.Count, res.Capped)
	}
	if res.Intel != 1 || res.Hits[0].Kind != "intel-dns" {
		t.Fatalf("the threat-intel hit was cut in favour of earlier heuristic rows: %+v", res.Hits)
	}
}
