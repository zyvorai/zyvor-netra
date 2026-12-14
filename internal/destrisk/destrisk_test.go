// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package destrisk

import (
	"fmt"
	"testing"

	"github.com/zyvorai/netra/internal/intel"
	"github.com/zyvorai/netra/internal/models"
)

func TestBuildRanksAIAndIntel(t *testing.T) {
	agents := []models.AgentStatus{{
		AgentReport: models.AgentReport{
			TLSMetadata: []models.TLSMetadataStat{{SNI: "api.openai.com", Handshakes: 9}},
			Stats: []models.DestinationStat{{
				DestinationIP: "203.0.113.50", Packets: 50000, Protocol: "TCP",
			}},
		},
	}}
	feed := []intel.Entry{{Type: "ip", Value: "203.0.113.50", Direction: "egress"}}
	res := Build(agents, feed, 50)
	if res.Count < 1 {
		t.Fatalf("%+v", res)
	}
	top := res.Destinations[0]
	if top.Score < 20 {
		t.Fatalf("expected elevated score: %+v", top)
	}
}

// Destinations with equal score and packets were ordered by map iteration.
func TestEqualScoreDestinationsAreOrdered(t *testing.T) {
	var stats []models.DestinationStat
	for i := 1; i <= 30; i++ {
		stats = append(stats, models.DestinationStat{DestinationIP: fmt.Sprintf("203.0.113.%d", i), Packets: 10})
	}
	res := Build([]models.AgentStatus{{AgentReport: models.AgentReport{Stats: stats}}}, nil, 50)
	if res.Count != 30 {
		t.Fatalf("count %d", res.Count)
	}
	for i := 1; i < len(res.Destinations); i++ {
		if res.Destinations[i-1].Destination > res.Destinations[i].Destination {
			t.Fatalf("not ordered: %s before %s", res.Destinations[i-1].Destination, res.Destinations[i].Destination)
		}
	}
}
