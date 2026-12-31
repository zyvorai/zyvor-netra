// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package observability

import (
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/flowexport"
	"github.com/zyvorai/netra/internal/flowlog"
	"github.com/zyvorai/netra/internal/models"
)

// An ingress row's destination is the pod itself; the edge and the export must
// name the source.
func TestIngressPeerIsTheSource(t *testing.T) {
	st := models.DestinationStat{Namespace: "ns", Pod: "web", Protocol: "TCP", Direction: "ingress",
		SourceIP: "10.0.0.9", DestinationIP: "10.42.0.5", Port: 8080, Packets: 1, Bytes: 100}
	edges := Topology([]models.AgentStatus{{AgentReport: models.AgentReport{Stats: []models.DestinationStat{st}}}}, 10)
	if len(edges) != 1 || edges[0].Destination != "10.0.0.9" || edges[0].LocalPort != 8080 || edges[0].Direction != "ingress" {
		t.Fatalf("%+v", edges)
	}

	l, now := flowlog.New(), time.Now()
	l.Ingest(now, models.AgentReport{Node: "n1"})
	l.Ingest(now, models.AgentReport{Node: "n1", Stats: []models.DestinationStat{st}})
	recs := l.Query(flowlog.Query{Since: now.Add(-time.Hour), Limit: 10}).Records
	sum := flowexport.Build(recs, 10)
	if len(sum.Flows) != 1 || sum.Flows[0].SourceIPv4Address != "10.0.0.9" || sum.Flows[0].DestinationTransportPort != 8080 {
		t.Fatalf("records %+v flows %+v", recs, sum.Flows)
	}
}
