// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package flowlog

import (
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

func TestAgentRestartDoesNotRecountASmallerSum(t *testing.T) {
	l := New()
	now := time.Now()
	report := func(started time.Time, packets uint64) {
		l.Ingest(now, models.AgentReport{Node: "n1", AgentStartedAt: started, Stats: []models.DestinationStat{
			{Namespace: "ns", Pod: "p", DestinationIP: "10.0.0.2", Port: 443, Protocol: "TCP", Direction: "egress", Packets: packets},
		}})
	}
	report(now, 100)
	report(now.Add(time.Second), 60)
	if res := l.Query(Query{Since: now.Add(-time.Hour), Limit: 10}); len(res.Records) != 0 {
		t.Fatalf("counted again after a restart: %+v", res.Records)
	}
	report(now.Add(time.Second), 70)
	res := l.Query(Query{Since: now.Add(-time.Hour), Limit: 10})
	if len(res.Records) != 1 || res.Records[0].Packets != 10 {
		t.Fatalf("%+v", res.Records)
	}
}
