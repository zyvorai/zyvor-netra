// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package echblind

import (
	"fmt"
	"testing"

	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/tlsfp"
)

func TestBuildMissingSNI(t *testing.T) {
	agents := []models.AgentStatus{{
		AgentReport: models.AgentReport{
			Node: "n1",
			ConnectionAttempts: []models.ConnectionAttemptStat{{
				Namespace: "prod", Pod: "api-1", RemoteIP: "1.2.3.4", RemotePort: 443, Attempts: 9,
			}},
		},
	}}
	res := Build(agents, nil, 50)
	if res.MissingSNI != 1 || res.Count < 1 {
		t.Fatalf("%+v", res)
	}
}

func TestBuildECHHello(t *testing.T) {
	res := Build(nil, []tlsfp.Observation{{
		Fingerprint: tlsfp.Fingerprint{JA3: "abc", ECH: true, SNI: ""},
		Count:       2,
	}}, 10)
	if res.ECHHello != 1 {
		t.Fatalf("%+v", res)
	}
}

func manyMissingSNI(n int) []models.AgentStatus {
	var cs []models.ConnectionAttemptStat
	for i := 0; i < n; i++ {
		cs = append(cs, models.ConnectionAttemptStat{
			Namespace: "prod", Pod: fmt.Sprintf("p-%d", i), RemoteIP: "1.2.3.4", RemotePort: 443, Attempts: 1,
		})
	}
	return []models.AgentStatus{{AgentReport: models.AgentReport{Node: "n1", ConnectionAttempts: cs}}}
}

// An ECH ClientHello is the most severe finding and is collected last; a cut
// in collection order dropped it first.
func TestLimitKeepsTheMostSevereFindings(t *testing.T) {
	res := Build(manyMissingSNI(20), []tlsfp.Observation{{Fingerprint: tlsfp.Fingerprint{ECH: true, SNI: "x.example"}, Count: 3}}, 5)
	if res.Count != 5 || !res.Capped {
		t.Fatalf("count=%d capped=%v", res.Count, res.Capped)
	}
	if res.Findings[0].Kind != "ech-hello" {
		t.Fatalf("most severe finding was cut: first is %s", res.Findings[0].Kind)
	}
	if res.MissingSNI != 20 || res.ECHHello != 1 {
		t.Fatalf("counters must cover every finding: %+v", res)
	}
}

func TestCappedOnlyWhenFindingsWereLeftOut(t *testing.T) {
	res := Build(manyMissingSNI(5), nil, 5)
	if res.Count != 5 || res.Capped {
		t.Fatalf("exactly at the limit is not capped: %+v", res)
	}
	if res = Build(manyMissingSNI(6), nil, 5); !res.Capped {
		t.Fatalf("one over the limit is capped")
	}
}

func TestSNISeenForTheWorkloadSuppressesMissingSNI(t *testing.T) {
	a := manyMissingSNI(1)
	a[0].TLSMetadata = []models.TLSMetadataStat{{SNI: "api.example.com", Handshakes: 4, Namespace: "prod", Pod: "p-0"}}
	if r := Build(a, nil, 10); r.MissingSNI != 0 {
		t.Fatalf("%+v", r)
	}
	a[0].Stale = true
	if r := Build(a, nil, 10); r.Count != 0 {
		t.Fatalf("stale agents are skipped: %+v", r)
	}
}

func TestECHCDNSuffixMatch(t *testing.T) {
	a := []models.AgentStatus{{AgentReport: models.AgentReport{Node: "n1", TLSMetadata: []models.TLSMetadataStat{
		{SNI: "WWW.Cloudflare.com.", Handshakes: 2, Namespace: "prod", Pod: "a"},
		{SNI: "notcloudflare.com", Handshakes: 2, Namespace: "prod", Pod: "a"},
		{SNI: "fastly.net", Handshakes: 1, Namespace: "prod", Pod: "a"},
	}}}}
	r := Build(a, nil, 10)
	if r.ECHCDN != 2 {
		t.Fatalf("want 2 CDN hits (not the look-alike), got %+v", r)
	}
}
