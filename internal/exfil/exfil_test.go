// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package exfil

import (
	"fmt"
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func TestBuildFanOut(t *testing.T) {
	var stats []models.DestinationStat
	for i := 1; i <= 20; i++ {
		stats = append(stats, models.DestinationStat{
			Namespace: "prod", Pod: "api-1", WorkloadName: "api",
			DestinationIP: fmt.Sprintf("203.0.113.%d", i), Packets: 10000,
		})
	}
	agents := []models.AgentStatus{{AgentReport: models.AgentReport{Node: "n1", Stats: stats}}}
	res := Build(agents, 50)
	if res.Count != 1 || res.Findings[0].ExternalDsts < 15 {
		t.Fatalf("%+v", res)
	}
}

// 100.64.0.0/10 is shared (carrier-grade NAT) space used inside clusters, not
// the public internet.
func TestSharedAddressSpaceIsNotExternal(t *testing.T) {
	var stats []models.DestinationStat
	for i := 1; i <= 40; i++ {
		stats = append(stats, models.DestinationStat{
			Namespace: "prod", Pod: "api-1", WorkloadName: "api",
			DestinationIP: fmt.Sprintf("100.64.1.%d", i), Packets: 10,
		})
	}
	res := Build([]models.AgentStatus{{AgentReport: models.AgentReport{Node: "n1", Stats: stats}}}, 50)
	if res.Count != 0 {
		t.Fatalf("40 destinations in 100.64.0.0/10 reported as external fan-out: %+v", res.Findings)
	}
}

// The same destination spelled both ways is one destination.
func TestIPv4MappedDestinationCountsOnce(t *testing.T) {
	var stats []models.DestinationStat
	for i := 1; i <= 8; i++ {
		for _, ip := range []string{fmt.Sprintf("203.0.113.%d", i), fmt.Sprintf("::ffff:203.0.113.%d", i)} {
			stats = append(stats, models.DestinationStat{Namespace: "prod", Pod: "api-1", WorkloadName: "api", DestinationIP: ip, Packets: 400000})
		}
	}
	res := Build([]models.AgentStatus{{AgentReport: models.AgentReport{Node: "n1", Stats: stats}}}, 50)
	if res.Count != 1 {
		t.Fatalf("%+v", res)
	}
	if f := res.Findings[0]; f.UniqueDsts != 8 || f.ExternalDsts != 8 {
		t.Fatalf("unique=%d external=%d, want 8 and 8", f.UniqueDsts, f.ExternalDsts)
	}
}

// Findings with the same score and namespace/pod (a workload row with no pod)
// were ordered by map iteration, so the list and its cut at the limit changed
// from call to call.
func TestEqualScoreFindingsAreOrdered(t *testing.T) {
	var stats []models.DestinationStat
	for w := 0; w < 20; w++ {
		for i := 1; i <= 20; i++ {
			stats = append(stats, models.DestinationStat{
				Namespace: "prod", WorkloadKind: "Deployment", WorkloadName: fmt.Sprintf("w%02d", w),
				DestinationIP: fmt.Sprintf("203.0.113.%d", i), Packets: 10,
			})
		}
	}
	res := Build([]models.AgentStatus{{AgentReport: models.AgentReport{Node: "n1", Stats: stats}}}, 50)
	if res.Count != 20 {
		t.Fatalf("count %d", res.Count)
	}
	for i := 1; i < len(res.Findings); i++ {
		if res.Findings[i-1].WorkloadName > res.Findings[i].WorkloadName {
			t.Fatalf("not ordered: %s before %s", res.Findings[i-1].WorkloadName, res.Findings[i].WorkloadName)
		}
	}
}
