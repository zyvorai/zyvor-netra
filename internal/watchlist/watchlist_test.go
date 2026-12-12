package watchlist

import (
	"encoding/json"
	"testing"

	"github.com/zyvorai/netra/internal/intel"
	"github.com/zyvorai/netra/internal/models"
)

func TestMatchIPAndDNS(t *testing.T) {
	r := Match([]models.AgentStatus{{AgentReport: models.AgentReport{
		Node:      "n1",
		Stats:     []models.DestinationStat{{DestinationIP: "203.0.113.9", Packets: 4, Namespace: "prod", Pod: "api"}},
		DNSHealth: []models.DNSHealthStat{{Name: "bad.example.", Queries: 2}},
	}}}, []intel.Entry{{Type: "ip", Value: "203.0.113.9"}, {Type: "dns", Value: "bad.example"}, {Type: "ip", Value: "192.0.2.1"}}, 50)
	if r.Count != 2 {
		t.Fatalf("%#v", r)
	}
}

func agentWithFlows(ips ...string) []models.AgentStatus {
	var st []models.DestinationStat
	for i, ip := range ips {
		st = append(st, models.DestinationStat{DestinationIP: ip, Packets: uint64(i + 1), Namespace: "prod", Pod: "api"})
	}
	return []models.AgentStatus{{AgentReport: models.AgentReport{Node: "n1", Stats: st}}}
}

// The console reads lowercase names; an untagged struct serialised as Type,
// Value, Kind and the page showed blanks.
func TestHitJSONUsesTheNamesTheConsoleReads(t *testing.T) {
	r := Match(agentWithFlows("203.0.113.9"), []intel.Entry{{Type: "ip", Value: "203.0.113.9"}}, 10)
	b, _ := json.Marshal(r)
	var back struct {
		Hits []map[string]any `json:"hits"`
	}
	if err := json.Unmarshal(b, &back); err != nil || len(back.Hits) != 1 {
		t.Fatalf("%s", b)
	}
	for _, k := range []string{"type", "value", "kind", "node", "subject", "packets", "blocked"} {
		if _, ok := back.Hits[0][k]; !ok {
			t.Errorf("missing %q in %s", k, b)
		}
	}
	if _, ok := back.Hits[0]["Type"]; ok {
		t.Errorf("capitalised name leaked: %s", b)
	}
}

func TestCappedOnlyWhenAMatchWasLeftOut(t *testing.T) {
	feed := []intel.Entry{{Type: "ip", Value: "203.0.113.1"}, {Type: "ip", Value: "203.0.113.2"}}
	ag := agentWithFlows("203.0.113.1", "203.0.113.2")
	if r := Match(ag, feed, 2); r.Count != 2 || r.Capped {
		t.Fatalf("exactly at the limit is not capped: %+v", r)
	}
	if r := Match(ag, feed, 1); r.Count != 1 || !r.Capped {
		t.Fatalf("a dropped match is capped: %+v", r)
	}
}

func TestCIDRAndMappedIPv6(t *testing.T) {
	ag := agentWithFlows("203.0.113.9", "::ffff:198.51.100.7", "192.0.2.1")
	r := Match(ag, []intel.Entry{
		{Type: "cidr", Value: "203.0.113.0/24"},
		{Type: "ip", Value: "198.51.100.7"},
		{Type: "ip", Value: "::ffff:192.0.2.1"},
		{Type: "cidr", Value: "2001:db8::/32"},
		{Type: "ip", Value: "not-an-ip"},
		{Type: "cidr", Value: "garbage"},
	}, 10)
	if r.Count != 3 {
		t.Fatalf("want 3 hits, got %+v", r.Hits)
	}
	if r.Checked != 6 {
		t.Fatalf("checked %d", r.Checked)
	}
}

func TestDNSAndSNISuffixMatchNotLookAlikes(t *testing.T) {
	ag := []models.AgentStatus{{AgentReport: models.AgentReport{Node: "n1",
		DNSHealth:   []models.DNSHealthStat{{Name: "a.Bad.Example.", Queries: 3}, {Name: "notbad.example", Queries: 1}},
		TLSMetadata: []models.TLSMetadataStat{{SNI: "x.bad.example", Handshakes: 2}, {SNI: "badxexample", Handshakes: 9}},
	}}}
	r := Match(ag, []intel.Entry{{Type: "dns", Value: "bad.example"}, {Type: "sni", Value: "BAD.example."}}, 10)
	if r.Count != 2 {
		t.Fatalf("want one dns and one sni hit, got %+v", r.Hits)
	}
}

func TestEventsMatchAndCountBlocked(t *testing.T) {
	ag := []models.AgentStatus{{AgentReport: models.AgentReport{Node: "n1",
		Events: []models.FastPathEvent{{DestinationIP: "203.0.113.5", Action: "blocked", Namespace: "prod", Pod: "api"}},
	}}}
	r := Match(ag, []intel.Entry{{Type: "ip", Value: "203.0.113.5"}}, 10)
	if r.Count != 1 || r.Hits[0].Blocked != 1 || r.Hits[0].Kind != "event" {
		t.Fatalf("%+v", r.Hits)
	}
}
