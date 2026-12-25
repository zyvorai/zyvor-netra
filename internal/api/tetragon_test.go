// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/flowlog"
	"github.com/zyvorai/netra/internal/models"
)

func TestTetragonCorrelatesWithWorkloadAndFlows(t *testing.T) {
	now := time.Unix(1000, 0)
	agents := []models.AgentStatus{{AgentReport: models.AgentReport{
		Node:      "n1",
		Workloads: []models.WorkloadIdentity{{Namespace: "shop", Pod: "api-1"}},
		Tetragon: &models.TetragonSummary{Attached: true, Exec: 2, Events: []models.TetragonEvent{
			{Type: "exec", Namespace: "shop", Pod: "api-1", PID: 42, Time: now},
			{Type: "file", Namespace: "other", Pod: "x", Time: now.Add(time.Second)},
		}},
	}}}
	recs := []flowlog.Record{
		{Node: "n1", Namespace: "shop", Pod: "api-1", Peer: "10.0.0.9", Port: 443, Bytes: 900},
		{Node: "n1", Namespace: "shop", Pod: "api-1", Peer: "10.0.0.8", Port: 80, Bytes: 10, PID: 42},
		{Node: "n2", Namespace: "shop", Pod: "api-1", Peer: "10.0.0.7", Port: 80, Bytes: 10},
	}
	v := buildTetragon(agents, recs, "", "", "")
	if v.Reporting != 1 || len(v.Events) != 2 || v.Events[0].Type != "file" || len(v.Nodes[0].Events) != 0 {
		t.Fatalf("view = %+v", v)
	}
	e := v.Events[1]
	if !e.NetraWorkload || len(e.Flows) != 2 || !e.Flows[0].SamePID || e.Flows[0].Peer != "10.0.0.8" || e.Flows[1].SamePID {
		t.Fatalf("event = %+v", e)
	}
	if got := buildTetragon(agents, recs, "shop", "", "file"); len(got.Events) != 0 {
		t.Fatalf("filters kept %+v", got.Events)
	}
}
