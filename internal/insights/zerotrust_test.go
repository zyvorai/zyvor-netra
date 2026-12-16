// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package insights

import (
	"reflect"
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

const ztSrc = "workload:prod:deployment:api"

func ztNodes(extra ...models.DependencyNode) []models.DependencyNode {
	return append([]models.DependencyNode{{ID: ztSrc, Kind: "workload", Namespace: "prod", Name: "api", WorkloadKind: "Deployment"}}, extra...)
}

func ztAgent(stale bool, sni ...models.TLSMetadataStat) models.AgentStatus {
	a := models.AgentStatus{Stale: stale}
	a.Workloads = []models.WorkloadIdentity{{Namespace: "prod", Pod: "api-1", WorkloadKind: "Deployment", WorkloadName: "api", Labels: map[string]string{"app": "api"}}}
	a.TLSMetadata = sni
	return a
}

func ztSNI(host string, n uint64) models.TLSMetadataStat {
	return models.TLSMetadataStat{Namespace: "prod", Pod: "api-1", WorkloadKind: "Deployment", WorkloadName: "api", SNI: host, Handshakes: n}
}

func TestZeroTrustSourceKeyMatchesNodeID(t *testing.T) {
	if got := sourceKey("prod", "api-1", "Deployment", "api", 0); got != ztSrc {
		t.Fatalf("sourceKey = %q, want %q: the fixtures below would never match", got, ztSrc)
	}
}

func TestZeroTrustSkipsStaleAgentsAndUnlabelledWorkloads(t *testing.T) {
	g := models.DependencyGraph{Nodes: ztNodes(models.DependencyNode{ID: "ext", Kind: "external", IP: "203.0.113.9"}),
		Edges: []models.DependencyEdge{{Source: ztSrc, Target: "ext", External: true, Packets: 1}}}
	if got := ZeroTrust(g, []models.AgentStatus{ztAgent(true)}, 10); len(got) != 0 {
		t.Fatalf("a stale agent's workloads produced drafts: %+v", got)
	}
	bare := ztAgent(false)
	bare.Workloads[0].Labels = nil
	bare.Workloads[0].Pod = ""
	bare.Workloads[0].WorkloadKind = ""
	if got := ZeroTrust(g, []models.AgentStatus{bare}, 10); len(got) != 0 {
		t.Fatalf("a workload with no usable selector produced drafts: %+v", got)
	}
}

func TestZeroTrustDedupesEdgesAndUsesV6HostMask(t *testing.T) {
	g := models.DependencyGraph{Nodes: ztNodes(
		models.DependencyNode{ID: "p6", Kind: "pod", IP: "fd00::5"},
		models.DependencyNode{ID: "ext", Kind: "external", IP: "203.0.113.9"},
		models.DependencyNode{ID: "bad", Kind: "pod", IP: "not-an-ip"},
		models.DependencyNode{ID: "noip", Kind: "pod"},
	), Edges: []models.DependencyEdge{
		{Source: ztSrc, Target: "p6", Protocol: "TCP", Packets: 1},
		{Source: ztSrc, Target: "p6", Protocol: "TCP", Packets: 2}, // same destination again
		{Source: ztSrc, Target: "ext", External: true, Packets: 1},
		{Source: ztSrc, Target: "ext", External: true, Packets: 9},
		{Source: ztSrc, Target: "bad", Packets: 1},
		{Source: ztSrc, Target: "noip", Packets: 1},
		{Source: "missing", Target: "p6", Packets: 1},
	}}
	got := ZeroTrust(g, []models.AgentStatus{ztAgent(false)}, 10)
	if len(got) != 2 {
		t.Fatalf("want one allow and one deny draft, got %d: %+v", len(got), got)
	}
	for _, d := range got {
		switch d.Kind {
		case "allow_cidr":
			if d.Draft["cidr"] != "fd00::5/128" {
				t.Fatalf("v6 host mask: %v", d.Draft["cidr"])
			}
		case "deny_external":
			if d.Draft["ip"] != "203.0.113.9" {
				t.Fatalf("deny ip: %v", d.Draft["ip"])
			}
		default:
			t.Fatalf("unexpected kind %q", d.Kind)
		}
	}
}

func TestZeroTrustLimitCapsEdgeAndSNIDrafts(t *testing.T) {
	var nodes []models.DependencyNode
	var edges []models.DependencyEdge
	for i := 0; i < 5; i++ {
		id := string(rune('a' + i))
		nodes = append(nodes, models.DependencyNode{ID: id, Kind: "pod", IP: "10.0.0." + string(rune('1'+i))})
		edges = append(edges, models.DependencyEdge{Source: ztSrc, Target: id, Packets: 1})
	}
	g := models.DependencyGraph{Nodes: ztNodes(nodes...), Edges: edges}
	ag := []models.AgentStatus{ztAgent(false, ztSNI("a.example", 5), ztSNI("b.example", 4))}
	if got := ZeroTrust(g, ag, 3); len(got) != 3 {
		t.Fatalf("limit 3 returned %d drafts", len(got))
	}
	// A non-positive limit means the default, not "nothing".
	if got := ZeroTrust(g, ag, 0); len(got) == 0 {
		t.Fatal("limit 0 returned nothing")
	}
}

func TestZeroTrustSNIDraftsAreTopThreeLowercasedAndDeterministic(t *testing.T) {
	g := models.DependencyGraph{Nodes: ztNodes()}
	sni := []models.TLSMetadataStat{
		ztSNI("Zeta.Example", 10), ztSNI("alpha.example", 10), ztSNI("mid.example", 10),
		ztSNI("beta.example", 10), ztSNI("big.example", 99), ztSNI("BIG.example", 1),
	}
	names := func() []string {
		var out []string
		for _, d := range ZeroTrust(g, []models.AgentStatus{ztAgent(false, sni...)}, 10) {
			if d.Kind != "allow_sni" {
				t.Fatalf("unexpected kind %q", d.Kind)
			}
			out = append(out, d.Draft["name"].(string))
		}
		return out
	}
	first := names()
	if len(first) != 3 || first[0] != "big.example" {
		t.Fatalf("want 3 hosts led by the busiest (counts folded across case), got %v", first)
	}
	// Equal handshake counts must not make the chosen hosts depend on map order.
	for i := 0; i < 50; i++ {
		if got := names(); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d chose %v, first run chose %v", i, got, first)
		}
	}
	if first[1] != "alpha.example" || first[2] != "beta.example" {
		t.Fatalf("ties should break by name: %v", first)
	}
}
