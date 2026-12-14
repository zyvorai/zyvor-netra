// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package encdns

import (
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func TestMatchDoTAndDoH(t *testing.T) {
	agents := []models.AgentStatus{{
		AgentReport: models.AgentReport{
			Node: "n1",
			Stats: []models.DestinationStat{{
				DestinationIP: "1.1.1.1", Port: 853, Protocol: "TCP", Packets: 9, Namespace: "ns", Pod: "p",
			}},
			TLSMetadata: []models.TLSMetadataStat{{
				SNI: "cloudflare-dns.com", Handshakes: 2, Namespace: "ns", Pod: "p",
			}},
		},
	}}
	res := Match(agents, 50)
	if res.DoT < 1 || res.DoH < 1 {
		t.Fatalf("%+v", res)
	}
}

// Capped means more matches existed than were returned. Non-matching rows seen
// after the limit is reached must not set it, and a DoH match dropped at the
// limit must.
func TestCappedReflectsDroppedMatches(t *testing.T) {
	dot := models.DestinationStat{DestinationIP: "1.1.1.1", Port: 853, Protocol: "TCP", Packets: 9, Namespace: "ns", Pod: "p"}
	other := models.DestinationStat{DestinationIP: "10.0.0.9", Port: 443, Protocol: "TCP", Packets: 9, Namespace: "ns", Pod: "p"}
	res := Match([]models.AgentStatus{{AgentReport: models.AgentReport{Node: "n1", Stats: []models.DestinationStat{dot, other}}}}, 1)
	if res.Count != 1 || res.Capped {
		t.Errorf("exactly the limit of matches and a non-match after it: Capped=%v Count=%d", res.Capped, res.Count)
	}
	res = Match([]models.AgentStatus{{AgentReport: models.AgentReport{
		Node: "n1", Stats: []models.DestinationStat{dot},
		TLSMetadata: []models.TLSMetadataStat{{SNI: "dns.google", Handshakes: 2, Namespace: "ns", Pod: "p"}},
	}}}, 1)
	if res.Count != 1 || !res.Capped {
		t.Errorf("a DoH match was dropped at the limit but Capped=%v Count=%d", res.Capped, res.Count)
	}
}
