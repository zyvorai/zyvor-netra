// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package sysctlaudit

import (
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func agentWith(node string, entries ...models.SysctlAuditEntry) models.AgentStatus {
	return models.AgentStatus{
		AgentReport: models.AgentReport{Node: node, SysctlNetworkAudit: models.SysctlAuditSnapshot{Entries: entries}},
	}
}

func TestBuildCountsFindingsBySeverity(t *testing.T) {
	agents := []models.AgentStatus{
		agentWith("node-a",
			models.SysctlAuditEntry{Name: "net.ipv4.conf.eth0.rp_filter", Interface: "eth0", Category: CategorySecurity, Value: "0"}, // critical
			models.SysctlAuditEntry{Name: "net.ipv4.tcp_sack", Category: CategoryTCP, Value: "0"},                                    // warning
			models.SysctlAuditEntry{Name: "net.ipv4.ip_forward", Category: CategorySecurity, Value: "1"},                             // info
		),
	}
	got := Build(agents, 0)
	if got.Summary.Nodes != 1 {
		t.Fatalf("Summary.Nodes = %d, want 1", got.Summary.Nodes)
	}
	if got.Summary.Critical != 1 || got.Summary.Warnings != 1 || got.Summary.Informational != 1 {
		t.Fatalf("severity counts = %+v, want 1/1/1", got.Summary)
	}
}

func TestBuildSkipsStaleAgents(t *testing.T) {
	a := agentWith("node-a", models.SysctlAuditEntry{Name: "net.ipv4.tcp_syncookies", Category: CategorySecurity, Value: "0"})
	a.Stale = true
	got := Build([]models.AgentStatus{a}, 0)
	if got.Summary.Nodes != 0 || len(got.Nodes) != 0 {
		t.Fatalf("expected a stale agent to be skipped entirely, got %+v", got.Summary)
	}
}

func TestBuildCapsFindingsAtTopN(t *testing.T) {
	var entries []models.SysctlAuditEntry
	for range 10 {
		entries = append(entries, models.SysctlAuditEntry{Name: "net.ipv4.conf.eth0.rp_filter", Interface: "eth0", Category: CategorySecurity, Value: "0"})
	}
	got := Build([]models.AgentStatus{agentWith("node-a", entries...)}, 3)
	if len(got.Nodes[0].Findings) != 3 {
		t.Fatalf("len(Findings) = %d, want 3 (topN cap)", len(got.Nodes[0].Findings))
	}
	// Summary.Findings/Critical are true cluster-wide totals; only the
	// per-node display list is capped at topN.
	if got.Summary.Findings != 10 || got.Summary.Critical != 10 {
		t.Fatalf("Summary = %+v, want Findings=10 Critical=10 (uncapped totals)", got.Summary)
	}
}

func TestBuildOutliersFlagDisagreeingNodes(t *testing.T) {
	agents := []models.AgentStatus{
		agentWith("node-a", models.SysctlAuditEntry{Name: "net.ipv4.conf.eth0.rp_filter", Interface: "eth0", Category: CategorySecurity, Value: "1"}),
		agentWith("node-b", models.SysctlAuditEntry{Name: "net.ipv4.conf.eth0.rp_filter", Interface: "eth0", Category: CategorySecurity, Value: "1"}),
		agentWith("node-c", models.SysctlAuditEntry{Name: "net.ipv4.conf.eth0.rp_filter", Interface: "eth0", Category: CategorySecurity, Value: "0"}),
	}
	got := Build(agents, 0)
	if len(got.Outliers) != 1 {
		t.Fatalf("expected exactly one outlier group, got %d: %#v", len(got.Outliers), got.Outliers)
	}
	o := got.Outliers[0]
	if o.MajorityValue != "1" || len(o.OutlierNodes) != 1 || o.OutlierNodes[0] != "node-c" {
		t.Fatalf("unexpected outlier: %#v", o)
	}
}

func TestBuildOutliersIgnoreUnanimousValues(t *testing.T) {
	agents := []models.AgentStatus{
		agentWith("node-a", models.SysctlAuditEntry{Name: "net.ipv4.tcp_syncookies", Category: CategorySecurity, Value: "1"}),
		agentWith("node-b", models.SysctlAuditEntry{Name: "net.ipv4.tcp_syncookies", Category: CategorySecurity, Value: "1"}),
	}
	got := Build(agents, 0)
	if len(got.Outliers) != 0 {
		t.Fatalf("expected no outliers when every node agrees, got %#v", got.Outliers)
	}
}

func TestBuildOutliersToleratesDifferingInterfaceSets(t *testing.T) {
	// node-a only has eth0; node-b only has eth1 — these must not be
	// grouped together as if they were the same (name, interface) key.
	agents := []models.AgentStatus{
		agentWith("node-a", models.SysctlAuditEntry{Name: "net.ipv4.conf.eth0.rp_filter", Interface: "eth0", Category: CategorySecurity, Value: "1"}),
		agentWith("node-b", models.SysctlAuditEntry{Name: "net.ipv4.conf.eth1.rp_filter", Interface: "eth1", Category: CategorySecurity, Value: "0"}),
	}
	got := Build(agents, 0)
	if len(got.Outliers) != 0 {
		t.Fatalf("different interfaces on different nodes should not be compared as outliers, got %#v", got.Outliers)
	}
}

// With two nodes that disagree there is no majority. Which value is called the
// majority (and so which node is the outlier) must not depend on Go's map order,
// or the same fleet is reported differently on every request.
func TestBuildOutlierTieIsDeterministic(t *testing.T) {
	agents := []models.AgentStatus{
		agentWith("node-a", models.SysctlAuditEntry{Name: "net.ipv4.tcp_fin_timeout", Category: CategoryTCP, Value: "30"}),
		agentWith("node-b", models.SysctlAuditEntry{Name: "net.ipv4.tcp_fin_timeout", Category: CategoryTCP, Value: "60"}),
	}
	first := Build(agents, 0).Outliers
	if len(first) != 1 {
		t.Fatalf("outliers = %#v, want one group", first)
	}
	for i := 0; i < 200; i++ {
		got := Build(agents, 0).Outliers
		if len(got) != 1 || got[0].MajorityValue != first[0].MajorityValue || len(got[0].OutlierNodes) != 1 || got[0].OutlierNodes[0] != first[0].OutlierNodes[0] {
			t.Fatalf("run %d: %#v differs from the first run %#v", i, got, first)
		}
	}
}

func TestBuildOutlierGroupsWithEqualCountsKeepAStableOrder(t *testing.T) {
	var agents []models.AgentStatus
	for _, n := range []string{"node-a", "node-b", "node-c"} {
		v := "1"
		if n == "node-c" {
			v = "0"
		}
		agents = append(agents, agentWith(n,
			models.SysctlAuditEntry{Name: "net.ipv4.tcp_sack", Category: CategoryTCP, Value: v},
			models.SysctlAuditEntry{Name: "net.ipv4.tcp_timestamps", Category: CategoryTCP, Value: v},
			models.SysctlAuditEntry{Name: "net.ipv4.tcp_window_scaling", Category: CategoryTCP, Value: v},
		))
	}
	want := Build(agents, 0).Outliers
	for i := 0; i < 100; i++ {
		got := Build(agents, 0).Outliers
		for j := range want {
			if got[j].Name != want[j].Name {
				t.Fatalf("run %d: group %d is %s, was %s", i, j, got[j].Name, want[j].Name)
			}
		}
	}
	if want[0].Name != "net.ipv4.tcp_sack" {
		t.Fatalf("equal-count groups should sort by name, got %s first", want[0].Name)
	}
}
