package watchlist

import (
	"net/netip"
	"strings"

	"github.com/zyvorai/netra/internal/intel"
	"github.com/zyvorai/netra/internal/models"
)

const MaxHits = 500

// Hit is one feed entry seen in agent data. The JSON names are what the
// console and API clients read.
type Hit struct {
	Type      string `json:"type"`
	Value     string `json:"value"`
	Kind      string `json:"kind"`
	Node      string `json:"node"`
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
	Subject   string `json:"subject"`
	Packets   uint64 `json:"packets"`
	Blocked   uint64 `json:"blocked"`
}

type Result struct {
	Hits    []Hit `json:"hits"`
	Count   int   `json:"count"`
	Capped  bool  `json:"capped"`
	Checked int   `json:"checked"`

	limit int
}

func Match(agents []models.AgentStatus, entries []intel.Entry, limit int) Result {
	if limit <= 0 || limit > MaxHits {
		limit = MaxHits
	}
	out := Result{Hits: []Hit{}, Checked: len(entries), limit: limit}
	for _, e := range entries {
		if out.Capped {
			break
		}
		switch e.Type {
		case "ip":
			addr, err := netip.ParseAddr(e.Value)
			if err != nil {
				continue
			}
			scanIP(agents, e, addr.Unmap(), nil, &out, limit)
		case "cidr":
			pfx, err := netip.ParsePrefix(e.Value)
			if err != nil {
				continue
			}
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), unmappedBits(pfx)).Masked()
			scanIP(agents, e, netip.Addr{}, &pfx, &out, limit)
		case "dns":
			want := strings.ToLower(strings.TrimSuffix(e.Value, "."))
			for _, a := range agents {
				for _, d := range a.DNSHealth {
					if out.Capped {
						break
					}
					got := strings.ToLower(strings.TrimSuffix(d.Name, "."))
					if got == want || strings.HasSuffix(got, "."+want) {
						hit(&out, e, "dns", a.Node, d.Namespace, d.Pod, d.Name, d.Queries, d.Failures)
					}
				}
			}
		case "sni":
			want := strings.ToLower(strings.TrimSuffix(e.Value, "."))
			for _, a := range agents {
				for _, t := range a.TLSMetadata {
					if out.Capped {
						break
					}
					got := strings.ToLower(strings.TrimSuffix(t.SNI, "."))
					if got == want || strings.HasSuffix(got, "."+want) {
						hit(&out, e, "sni", a.Node, t.Namespace, t.Pod, t.SNI, t.Handshakes, t.Blocked)
					}
				}
			}
		}
	}
	out.Count = len(out.Hits)
	return out
}

func scanIP(agents []models.AgentStatus, e intel.Entry, addr netip.Addr, pfx *netip.Prefix, out *Result, limit int) {
	for _, a := range agents {
		for _, st := range a.Stats {
			if out.Capped {
				return
			}
			if ipHit(st.DestinationIP, addr, pfx) || ipHit(st.SourceIP, addr, pfx) {
				subj := st.DestinationIP
				if st.Namespace != "" && st.Pod != "" {
					subj = st.Namespace + "/" + st.Pod + " → " + st.DestinationIP
				}
				hit(out, e, "flow", a.Node, st.Namespace, st.Pod, subj, st.Packets, st.Blocked)
			}
		}
		for _, ev := range a.Events {
			if out.Capped {
				return
			}
			if ipHit(ev.DestinationIP, addr, pfx) || ipHit(ev.SourceIP, addr, pfx) {
				blk := uint64(0)
				if ev.Action == "blocked" {
					blk = 1
				}
				hit(out, e, "event", a.Node, ev.Namespace, ev.Pod, ev.Action+" "+ev.DestinationIP, 1, blk)
			}
		}
	}
}

func ipHit(raw string, addr netip.Addr, pfx *netip.Prefix) bool {
	got, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	// ::ffff:203.0.113.9 and 203.0.113.9 are the same host; a prefix of the
	// other family never contains it.
	got = got.Unmap()
	if pfx != nil {
		return pfx.Contains(got)
	}
	return got == addr
}

func hit(out *Result, e intel.Entry, kind, node, ns, pod, subject string, packets, blocked uint64) {
	// Capped means a match was found and left out, not that the list is full.
	if len(out.Hits) >= out.limit {
		out.Capped = true
		return
	}
	out.Hits = append(out.Hits, Hit{Type: e.Type, Value: e.Value, Kind: kind, Node: node, Namespace: ns, Pod: pod, Subject: subject, Packets: packets, Blocked: blocked})
}

// unmappedBits is the prefix length after ::ffff:0:0/96 is read as IPv4.
func unmappedBits(p netip.Prefix) int {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return p.Bits() - 96
	}
	return p.Bits()
}
