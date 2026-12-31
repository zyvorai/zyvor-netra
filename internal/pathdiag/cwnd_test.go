// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package pathdiag

import (
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func TestNoCwndPressureBeforeEstablished(t *testing.T) {
	for state, want := range map[uint64]int{0: 1, 1: 1, tcpSynSent: 0, tcpSynRecv: 0} {
		out := Build([]models.AgentStatus{{AgentReport: models.AgentReport{TCPPressure: []models.TCPPressureStat{
			{RemoteIP: "10.0.0.1", SendCWND: 1, PacketsOut: 1, TCPState: state},
		}}}}, 10)
		got := 0
		for _, a := range out.Summary.Anomalies {
			if a.Kind == "cwnd-pressure" {
				got++
			}
		}
		if got != want || out.Summary.CongestedFlows != uint64(want) {
			t.Errorf("state %d: %d anomalies, %d congested, want %d", state, got, out.Summary.CongestedFlows, want)
		}
	}
}
