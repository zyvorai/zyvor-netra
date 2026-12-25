// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package fleet

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/flowlog"
)

// A peer that never answers must not make the peers listed after it look down.
func TestHungPeerDoesNotStarveTheOthers(t *testing.T) {
	release := make(chan struct{})
	hung := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer hung.Close()
	defer close(release)
	var gotAuth string
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/api/v1/fleet":
			_, _ = w.Write([]byte(`{"agentCount":2,"staleAgents":1,"workloads":5}`))
		case "/api/v1/flows/history":
			_, _ = w.Write([]byte(`{"matched":1,"records":[{"peer":"10.0.0.9"}]}`))
		}
	}))
	defer ok.Close()
	peers := []Peer{{Name: "hung", URL: hung.URL}, {Name: "ok", URL: ok.URL, APIKey: "k", Tenant: "acme"}}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	mc := Aggregate(ctx, "home", Inventory{AgentCount: 1}, peers, nil)
	if len(mc.Clusters) != 3 || mc.Clusters[1].Name != "hung" || mc.Clusters[1].OK || mc.Clusters[1].Error == "" {
		t.Fatalf("hung peer: %+v", mc.Clusters)
	}
	if c := mc.Clusters[2]; !c.OK || c.AgentCount != 2 || c.Workloads != 5 || c.Tenant != "acme" || gotAuth != "Bearer k" {
		t.Fatalf("healthy peer: %+v auth=%q", c, gotAuth)
	}

	ctx, cancel = context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	roll := AggregateFlows(ctx, "home", flowlog.Result{}, flowlog.Query{}, peers, nil)
	if roll.Clusters[1].OK || !roll.Clusters[2].OK || len(roll.Records) != 1 || roll.Matched != 1 {
		t.Fatalf("flows: %+v", roll.Clusters)
	}
}

func TestRollupTenantsRiskAndOrder(t *testing.T) {
	out := RollupTenants(MultiCluster{Clusters: []ClusterSummary{
		{Name: "local", OK: true, AgentCount: 2},
		{Name: "b", Tenant: "acme", OK: true, AgentCount: 4, StaleAgents: 4},
		{Name: "a", Tenant: "acme"},
		{Name: "c", Tenant: "zed"},
	}})
	if out.Count != 3 || out.Untagged != 1 {
		t.Fatalf("%+v", out)
	}
	acme, zed, untagged := out.Tenants[0], out.Tenants[1], out.Tenants[2]
	if acme.Tenant != "acme" || acme.Clusters[0] != "a" || acme.ClusterCount != 2 || acme.OKClusters != 1 || acme.RiskScore != 60 || acme.Risk != "high" {
		t.Fatalf("acme %+v", acme)
	}
	if zed.RiskScore != 70 || zed.Risk != "high" || untagged.Tenant != "" || untagged.Risk != "low" {
		t.Fatalf("zed %+v untagged %+v", zed, untagged)
	}
}

func TestParsePeersSkipsIncompleteEntries(t *testing.T) {
	got := ParsePeers(" a|https://a/|k|t1 , bad, |https://x, b|https://b ")
	if len(got) != 2 || got[0] != (Peer{Name: "a", URL: "https://a", APIKey: "k", Tenant: "t1"}) || got[1] != (Peer{Name: "b", URL: "https://b"}) {
		t.Fatalf("%+v", got)
	}
}
