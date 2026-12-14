package insights

import (
	"bytes"
	"github.com/zyvorai/netra/internal/models"
	"testing"
)

func TestRecommendationsContainServiceAndReviewMarker(t *testing.T) {
	g := models.DependencyGraph{Nodes: []models.DependencyNode{
		{ID: "workload:prod:deployment:api", Kind: "workload", Namespace: "prod", Name: "api", WorkloadKind: "Deployment"},
		{ID: "service:prod:redis", Kind: "service", Namespace: "prod", Name: "redis", IP: "10.96.0.20"},
	}, Edges: []models.DependencyEdge{{Source: "workload:prod:deployment:api", Target: "service:prod:redis", Protocol: "TCP", Port: 6379, Packets: 100}}}
	agents := []models.AgentStatus{{AgentReport: models.AgentReport{Workloads: []models.WorkloadIdentity{{Namespace: "prod", Pod: "api-1", WorkloadKind: "Deployment", WorkloadName: "api", Labels: map[string]string{"app": "api"}}}}}}
	recs := Recommendations(g, agents, "prod", "api", 10)
	if len(recs) != 1 {
		t.Fatalf("recs=%d", len(recs))
	}
	if !bytes.Contains(recs[0].Manifest, []byte(`"toServices"`)) || !bytes.Contains(recs[0].Manifest, []byte(`review-required`)) {
		t.Fatalf("manifest=%s", recs[0].Manifest)
	}
}

// An IPv4-mapped destination must be written as an IPv4 /32: "::ffff:a.b.c.d/128"
// matches no IPv4 traffic in a CiliumNetworkPolicy.
func TestRecommendationsUnmapIPv4MappedDestination(t *testing.T) {
	g := models.DependencyGraph{Nodes: []models.DependencyNode{
		{ID: "workload:prod:deployment:api", Kind: "workload", Namespace: "prod", Name: "api", WorkloadKind: "Deployment"},
		{ID: "external:1", Kind: "external", IP: "::ffff:203.0.113.5"},
	}, Edges: []models.DependencyEdge{{Source: "workload:prod:deployment:api", Target: "external:1", Protocol: "TCP", Port: 443, Packets: 100}}}
	agents := []models.AgentStatus{{AgentReport: models.AgentReport{Workloads: []models.WorkloadIdentity{{Namespace: "prod", Pod: "api-1", WorkloadKind: "Deployment", WorkloadName: "api", Labels: map[string]string{"app": "api"}}}}}}
	recs := Recommendations(g, agents, "prod", "api", 10)
	if len(recs) != 1 {
		t.Fatalf("recs=%d", len(recs))
	}
	if !bytes.Contains(recs[0].Manifest, []byte(`"203.0.113.5/32"`)) || bytes.Contains(recs[0].Manifest, []byte("::ffff")) {
		t.Fatalf("manifest=%s", recs[0].Manifest)
	}
}

func TestZeroTrustUnmapsIPv4MappedDestination(t *testing.T) {
	g := models.DependencyGraph{Nodes: []models.DependencyNode{
		{ID: "workload:prod:deployment:api", Kind: "workload", Namespace: "prod", Name: "api", WorkloadKind: "Deployment"},
		{ID: "pod:1", Kind: "pod", IP: "::ffff:10.0.0.5"},
		{ID: "external:1", Kind: "external", IP: "::ffff:203.0.113.5"},
	}, Edges: []models.DependencyEdge{
		{Source: "workload:prod:deployment:api", Target: "pod:1", Protocol: "TCP", Port: 80, Packets: 5},
		{Source: "workload:prod:deployment:api", Target: "external:1", Protocol: "TCP", Port: 443, Packets: 5, External: true},
	}}
	agents := []models.AgentStatus{{AgentReport: models.AgentReport{Workloads: []models.WorkloadIdentity{{Namespace: "prod", Pod: "api-1", WorkloadKind: "Deployment", WorkloadName: "api", Labels: map[string]string{"app": "api"}}}}}}
	var sawAllow, sawDeny bool
	for _, d := range ZeroTrust(g, agents, 10) {
		switch d.Kind {
		case "allow_cidr":
			sawAllow = d.Draft["cidr"] == "10.0.0.5/32"
		case "deny_external":
			sawDeny = d.Draft["ip"] == "203.0.113.5"
		}
	}
	if !sawAllow || !sawDeny {
		t.Fatalf("allow=%v deny=%v: %+v", sawAllow, sawDeny, ZeroTrust(g, agents, 10))
	}
}
