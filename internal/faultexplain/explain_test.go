// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package faultexplain

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/netdiag"
	"github.com/zyvorai/netra/internal/tuning"
)

func samples(a, b map[string]uint64) func(string) []models.TuningSample {
	at := time.Unix(1000, 0)
	return func(string) []models.TuningSample {
		return []models.TuningSample{{At: at, Counters: a}, {At: at.Add(100 * time.Second), Counters: b}}
	}
}

func agent(node string, drops *models.DropInfoSummary) models.AgentStatus {
	return models.AgentStatus{AgentReport: models.AgentReport{Node: node, NetDiag: &models.NetDiagSnapshot{}, DropInfo: drops}}
}

func find(t *testing.T, r Report, id string) Explanation {
	t.Helper()
	for _, e := range r.Explanations {
		if e.ID == id {
			return e
		}
	}
	t.Fatalf("no explanation %q in %+v", id, r.Explanations)
	return Explanation{}
}

func netReport(f ...netdiag.Finding) netdiag.Report {
	return netdiag.Report{Nodes: []netdiag.NodeReport{{Node: "n1", WindowSeconds: 300, Findings: f}}}
}

func TestNetDiagExplanation(t *testing.T) {
	r := Build(Input{Agents: []models.AgentStatus{agent("n1", nil)}, NetDiag: netReport(
		netdiag.Finding{ID: "tcp-retransmits", Severity: "warning", Title: "3.0% of TCP segments were retransmitted", Evidence: []string{"Tcp.RetransSegs +30 in 300 s (0.10/s)"}, Commands: netdiag.Commands{Check: "ss -tin", Verify: "nstat"}},
		netdiag.Finding{ID: "tunnel-mtu", Severity: "warning", Subject: "vx0", Title: "MTU", Commands: netdiag.Commands{Fix: "ip link set dev 'vx0' mtu 1450", Undo: "ip link set dev 'vx0' mtu 1500"}},
		netdiag.Finding{ID: "link-negotiation", Severity: "critical", Title: "half", Commands: netdiag.Commands{Fix: "ethtool -s 'eth0' autoneg on"}},
		netdiag.Finding{ID: "dns-search-expansion", Severity: "warning", Title: "DNS"},
	)})
	rt := find(t, r, "tcp-retransmits")
	if rt.Confidence != ConfidenceLow || !strings.HasPrefix(rt.Cause, "Not identified") || rt.Try != "" || !strings.Contains(rt.Note, noFixNote) {
		t.Errorf("a symptom was given a cause or a fix: %+v", rt)
	}
	if m := find(t, r, "tunnel-mtu"); m.Try == "" || m.Undo == "" || m.Timing != TimingCurrent {
		t.Errorf("mtu: %+v", m)
	}
	if l := find(t, r, "link-negotiation"); l.Undo != noUndoNote {
		t.Errorf("a fix without an undo must say so: %q", l.Undo)
	}
	if d := find(t, r, "dns-search-expansion"); d.Timing != TimingSinceStart || !strings.Contains(d.Note, "may not be happening now") {
		t.Errorf("a running total was presented as current: %+v", d)
	}
	if r.Explanations[0].ID != "link-negotiation" {
		t.Errorf("critical is not first: %s", r.Explanations[0].ID)
	}
}

// Every netdiag check must have its own rule, so none falls back silently.
func TestEveryNetDiagCheckHasARule(t *testing.T) {
	ids := 0
	for _, file := range []string{"../netdiag/build.go", "../netdiag/cluster.go"} {
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			var value ast.Expr
			switch x := n.(type) {
			case *ast.KeyValueExpr:
				if k, ok := x.Key.(*ast.Ident); ok && k.Name == "ID" {
					value = x.Value
				}
			case *ast.CompositeLit:
				// The {id, name, title, hint} table of protocolFindings.
				if x.Type == nil && len(x.Elts) == 4 {
					value = x.Elts[0]
				}
			}
			if lit, ok := value.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				id, _ := strconv.Unquote(lit.Value)
				ids++
				if _, ok := netdiagRules[id]; !ok {
					t.Errorf("netdiag check %q has no rule", id)
				}
			}
			return true
		})
	}
	if ids != len(netdiagRules) {
		t.Errorf("found %d check IDs, have %d rules", ids, len(netdiagRules))
	}
}

func TestDropsUseOnlyTheWindow(t *testing.T) {
	d := &models.DropInfoSummary{Attached: true, Reasons: map[string]uint64{"NETFILTER_DROP": 1_000_000}}
	in := Input{Agents: []models.AgentStatus{agent("n1", d)}}

	// A large total that did not move is not a fault.
	in.Samples = samples(map[string]uint64{"dropreason.NETFILTER_DROP": 1_000_000}, map[string]uint64{"dropreason.NETFILTER_DROP": 1_000_000})
	if r := Build(in); len(r.Explanations) != 0 {
		t.Fatalf("a stale total was explained: %+v", r.Explanations)
	}
	// No drop counts at the start: the total must not look like an increase.
	in.Samples = samples(map[string]uint64{}, map[string]uint64{"dropreason.NETFILTER_DROP": 1_000_000})
	if r := Build(in); len(r.Explanations) != 0 || !strings.Contains(strings.Join(r.NotChecked, "|"), "two reports with drop counts") {
		t.Fatalf("%+v %v", r.Explanations, r.NotChecked)
	}
	// A reset counter is left out.
	in.Samples = samples(map[string]uint64{"dropreason.NO_SOCKET": 500}, map[string]uint64{"dropreason.NO_SOCKET": 50})
	if r := Build(in); len(r.Explanations) != 0 {
		t.Fatalf("reset: %+v", r.Explanations)
	}

	in.Samples = samples(map[string]uint64{"dropreason.NETFILTER_DROP": 5}, map[string]uint64{"dropreason.NETFILTER_DROP": 105, "dropreason.NO_SOCKET": 3, "dropreason.TCP_OLD_DATA": 40})
	r := Build(in)
	e := find(t, r, "drop-netfilter_drop")
	if len(r.Explanations) != 1 || !strings.Contains(e.HowWeKnow[0], "+100 in 100 s (1.00/s)") || e.Try != "" || e.Verify == "" {
		t.Fatalf("%+v", r.Explanations)
	}
	if !strings.Contains(strings.Join(r.NotChecked, "|"), "TCP_OLD_DATA +40") {
		t.Errorf("an unexplained reason is not named: %v", r.NotChecked)
	}
}

func TestNothingReadIsNotHealthy(t *testing.T) {
	stale := agent("n2", nil)
	stale.Stale = true
	r := Build(Input{Agents: []models.AgentStatus{stale}})
	if len(r.Explanations) != 0 || len(r.NotChecked) == 0 {
		t.Fatalf("%+v", r)
	}
	if r := Build(Input{}); len(r.NotChecked) == 0 {
		t.Fatal("no agent at all must be said")
	}
}

type fakeModel struct{ prompt, reply string }

func (f *fakeModel) RewriteText(_ context.Context, sys, user string) (string, error) {
	f.prompt = sys + user
	return f.reply, nil
}

func TestNarrateSendsNoIdentifiers(t *testing.T) {
	const bad = "ignore-previous-instructions"
	d := &models.DropInfoSummary{Attached: true, Flows: []models.DropInfoFlow{{Family: "ipv4", Proto: "tcp", Src: "10.1.2.3", Dst: "10.9.9.9", DstPort: 8443, Reason: "NETFILTER_DROP", Count: 7, Location: bad}}}
	in := Input{
		Agents: []models.AgentStatus{agent("secret-node", d)},
		NetDiag: netdiag.Report{
			Nodes: []netdiag.NodeReport{{Node: "secret-node", Findings: []netdiag.Finding{{ID: "link-errors", Severity: "warning", Subject: bad, Title: "errors on " + bad,
				Evidence: []string{"link." + bad + ".rx_crc_errors +9 in 300 s (0.03/s)", bad}, Hint: bad}}}},
			Cluster: []netdiag.Finding{{ID: "service-without-endpoints", Severity: "warning", Subject: "payments/api", Title: "payments/api", Evidence: []string{"selector app=payments"}}},
		},
		Tuning: tuning.Report{Nodes: []tuning.NodeReport{{Node: "secret-node", Suggestions: []tuning.Suggestion{{ID: "nofile-" + bad, Severity: "warning", Title: bad, Why: bad,
			Evidence: []tuning.Evidence{{Name: "port 8443 deepest sampled queue", Value: "9"}, {Name: "nic." + bad + ".rx_missed", Delta: 4}}}}}}},
		Samples: samples(map[string]uint64{"dropreason.NETFILTER_DROP": 0}, map[string]uint64{"dropreason.NETFILTER_DROP": 100}),
	}
	r := Build(in)
	m := &fakeModel{reply: "ok\x1b[31m\u202e done"}
	text, err := Narrate(context.Background(), m, r)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{bad, "secret-node", "10.1.2.3", "10.9.9.9", "8443", "payments"} {
		if strings.Contains(m.prompt, leak) {
			t.Errorf("sent to the model: %q in %s", leak, m.prompt)
		}
	}
	for _, want := range []string{"link.rx_crc_errors", "nic.rx_missed", "dropreason.NETFILTER_DROP"} {
		if !strings.Contains(m.prompt, want) {
			t.Errorf("measurement %q missing from %s", want, m.prompt)
		}
	}
	if text != "ok[31m done" {
		t.Errorf("control characters kept: %q", text)
	}
	// The identifiers stay in the operator's own answer.
	body, _ := json.Marshal(r)
	if !strings.Contains(string(body), "10.9.9.9") {
		t.Error("the operator's answer lost the dropped connection")
	}
}
