// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package counterfactual

import (
	"context"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/flowlog"
)

type fakeQuerier struct{ recs []flowlog.Record } // oldest first

func (f fakeQuerier) Query(q flowlog.Query) flowlog.Result {
	res := flowlog.Result{Records: []flowlog.Record{}}
	for i := len(f.recs) - 1; i >= 0; i-- {
		if len(res.Records) < q.Limit {
			res.Records = append(res.Records, f.recs[i])
		}
	}
	return res
}

// The workload filter must apply before the row limit, not after it.
func TestFlowLogStoreWorkloadFilterBeforeLimit(t *testing.T) {
	base := time.Now().UTC().Add(-time.Hour)
	recs := []flowlog.Record{{ObservedAt: base, Peer: "10.0.0.1", Port: 80, Protocol: "tcp", Packets: 1, Namespace: "a", Pod: "target", WorkloadKind: "Deployment", WorkloadName: "target"}}
	for i := 1; i <= 5; i++ {
		recs = append(recs, flowlog.Record{ObservedAt: base.Add(time.Duration(i) * time.Minute), Peer: "10.0.0.2", Port: 80, Protocol: "tcp", Packets: 1, Namespace: "a", Pod: "other", WorkloadKind: "Deployment", WorkloadName: "other"})
	}
	s := FlowLogStore{Log: fakeQuerier{recs: recs}}
	got, err := s.Query(context.Background(), Query{Workload: "Deployment/a/target", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d flows for the workload, want 1", len(got))
	}
}
