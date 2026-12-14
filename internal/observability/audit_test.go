// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package observability

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func TestTopologyTiesAreDeterministic(t *testing.T) {
	var stats []models.DestinationStat
	for i := 0; i < 12; i++ {
		stats = append(stats, models.DestinationStat{Namespace: "ns", Pod: fmt.Sprintf("p-%02d", i), DestinationIP: "10.0.0.1", Port: 80, Protocol: "TCP", Packets: 5})
	}
	agents := []models.AgentStatus{{AgentReport: models.AgentReport{Node: "n", Stats: stats}}}
	want := Topology(agents, 5)
	for i := 0; i < 30; i++ {
		if got := Topology(agents, 5); !reflect.DeepEqual(got, want) {
			t.Fatalf("run %d differs:\n%v\n%v", i, got, want)
		}
	}
}
