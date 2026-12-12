// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package lateral

import (
	"fmt"
	"testing"

	"github.com/zyvorai/netra/internal/scandetect"
)

func TestBuildPlaybooks(t *testing.T) {
	res := Build([]scandetect.Finding{{
		ID: "f1", Type: scandetect.FindingLateral, Severity: scandetect.SevWarning,
		Namespace: "prod", Pod: "api-1",
	}}, 10)
	if res.Count != 1 || len(res.Playbooks[0].LeaseDrafts) == 0 {
		t.Fatalf("%+v", res)
	}
}

func finding(id string, typ scandetect.FindingType, sev scandetect.Severity) scandetect.Finding {
	return scandetect.Finding{ID: id, Type: typ, Severity: sev, Namespace: "prod", Pod: id}
}

func ids(r Result) []string {
	out := []string{}
	for _, p := range r.Playbooks {
		out = append(out, p.FindingID)
	}
	return out
}

func TestCriticalPlaybooksComeFirst(t *testing.T) {
	res := Build([]scandetect.Finding{
		finding("a-info", scandetect.FindingPortScan, scandetect.SevInfo),
		finding("b-warn", scandetect.FindingPortScan, scandetect.SevWarning),
		finding("c-crit", scandetect.FindingSYNFlood, scandetect.SevCritical),
	}, 10)
	got := ids(res)
	want := []string{"c-crit", "b-warn", "a-info"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order %v, want %v", got, want)
		}
	}
}

func TestLimitKeepsTheMostSevereNotTheFirstSeen(t *testing.T) {
	var in []scandetect.Finding
	for i := 0; i < 5; i++ {
		in = append(in, finding(string(rune('a'+i)), scandetect.FindingPortScan, scandetect.SevInfo))
	}
	in = append(in, finding("z-crit", scandetect.FindingLateral, scandetect.SevCritical))
	res := Build(in, 2)
	if res.Count != 2 || res.Playbooks[0].FindingID != "z-crit" {
		t.Fatalf("limit dropped the critical finding: %v", ids(res))
	}
}

func TestOrderIsDeterministic(t *testing.T) {
	in := []scandetect.Finding{
		finding("m", scandetect.FindingPortScan, scandetect.SevWarning),
		finding("k", scandetect.FindingPortScan, scandetect.SevWarning),
		finding("l", scandetect.FindingFanOut, scandetect.SevWarning),
	}
	first := ids(Build(in, 10))
	rev := []scandetect.Finding{in[2], in[1], in[0]}
	second := ids(Build(rev, 10))
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("order depends on input order: %v vs %v", first, second)
		}
	}
}

func TestOtherFindingTypesAreSkippedAndLimitIsClamped(t *testing.T) {
	var in []scandetect.Finding
	in = append(in, finding("dns", scandetect.FindingType("dns-tunnel"), scandetect.SevCritical))
	for i := 0; i < MaxPlaybooks+10; i++ {
		in = append(in, finding(fmt.Sprintf("f%03d", i), scandetect.FindingPortScan, scandetect.SevInfo))
	}
	if r := Build(in, 0); r.Count != MaxPlaybooks {
		t.Fatalf("limit 0 should clamp to %d, got %d", MaxPlaybooks, r.Count)
	}
	if r := Build(in, 1000); r.Count != MaxPlaybooks {
		t.Fatalf("oversize limit should clamp, got %d", r.Count)
	}
	if r := Build(in[:1], 5); r.Count != 0 || r.Playbooks == nil {
		t.Fatalf("unrelated finding produced a playbook or nil slice: %+v", r)
	}
}

func TestEachTypeGetsDraftsScopedToTheWorkload(t *testing.T) {
	for _, typ := range []scandetect.FindingType{scandetect.FindingLateral, scandetect.FindingPortScan, scandetect.FindingFanOut, scandetect.FindingSYNFlood} {
		r := Build([]scandetect.Finding{finding("x", typ, scandetect.SevWarning)}, 1)
		pb := r.Playbooks[0]
		if pb.Title == "" || len(pb.Steps) == 0 || len(pb.LeaseDrafts) == 0 {
			t.Errorf("%s: incomplete playbook %+v", typ, pb)
		}
		if d := pb.LeaseDrafts[0]; d["operation"] != "conn-rate-limit" || d["namespace"] != "prod" || d["pod"] != "x" {
			t.Errorf("%s: first draft not scoped to the pod: %v", typ, d)
		}
	}
}
