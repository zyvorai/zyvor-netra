// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package faultexplain

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/netdiag"
)

const (
	// dropMin is a heuristic: a handful of drops is normal on any host.
	dropMin      = 10
	dropPrefix   = "dropreason."
	maxDropFlows = 3
)

type dropRule struct {
	what, cause, confidence, check, note string
}

var (
	checksumRule = dropRule{"Packets are being discarded because their checksum is wrong.", "The data was corrupted, or a checksum offload is misreporting it. Which one is not identified.", ConfidenceLow,
		"ip -s -s link; ethtool -S <interface> | grep -iE 'csum|crc'; ethtool -k <interface> | grep checksum", "Look at the physical link and the offload settings of the receiving interface."}
	routeRule = dropRule{"Packets are being discarded because there is no route for them.", "The routing table has no usable route for these destinations.", ConfidenceHigh,
		"ip route; ip rule; ip route get <destination>", "Which route is missing depends on the destination: check one of the dropped connections."}
	filterRule = dropRule{"A packet filter program on this node is discarding packets.", "A BPF program or socket filter returned a drop verdict. It may be Netra's own rules, the CNI's or an application's filter.", ConfidenceMedium,
		"netractl drops; netractl ebpf attachments", "Find which program owns the path before changing anything."}
)

// dropRules covers the reasons whose meaning supports an explanation. Reasons
// the tuning advisor already turns into a suggestion are not repeated here.
var dropRules = map[string]dropRule{
	"NETFILTER_DROP": {"The host firewall is discarding packets.", "A netfilter rule (nftables, iptables or a NetworkPolicy) gave a drop verdict. Which rule is not identified.", ConfidenceHigh,
		"nft list ruleset; iptables -L -v -n   # look for drop rules whose counters rise", "Change the rule only if this traffic should be allowed."},
	"NO_SOCKET": {"Packets arrive for a port where nothing is listening.", "No socket is bound to the destination port. A stopped service, a wrong port in a client, or a port scan all look like this.", ConfidenceHigh,
		"ss -lntup", "Compare the destination ports of the dropped connections with the listening sockets."},
	"NEIGH_FAILED": {"Packets are being discarded because the next hop's hardware address could not be resolved.", "ARP or neighbour discovery got no answer: the next hop is down, on another VLAN or filtered. Which is not identified.", ConfidenceMedium,
		"ip neigh show | grep -E 'FAILED|INCOMPLETE'; ip route get <destination>", "Check the next hop of one of the dropped connections."},
	"NEIGH_QUEUEFULL": {"Packets are being discarded while waiting for the next hop's hardware address.", "Traffic is arriving faster than address resolution completes, usually because the next hop answers slowly or not at all.", ConfidenceMedium,
		"ip neigh show | grep -E 'FAILED|INCOMPLETE'", "Fix the unresolved neighbour before raising any limit."},
	"PKT_TOO_BIG": {"Packets are being discarded because they are larger than the path allows.", "A packet exceeded an interface or route MTU. Which hop is not identified.", ConfidenceMedium,
		"ip -s link; tracepath -n <destination>", "Find the smallest MTU on the path and make the sender match it."},
	"IP_OUTNOROUTES":    routeRule,
	"IP_INNOROUTES":     routeRule,
	"IP_RPFILTER":       {"The kernel is discarding packets because of reverse-path filtering.", "A packet arrived on an interface the node would not use to reply. Why the path is asymmetric is not identified.", ConfidenceHigh, "ip rule; ip route show table all; sysctl -a 2>/dev/null | grep '\\.rp_filter'", "Fix the route. Reverse-path filtering is a security control: loosen it only if the asymmetry is intended."},
	"IP_CSUM":           checksumRule,
	"TCP_CSUM":          checksumRule,
	"UDP_CSUM":          checksumRule,
	"SOCKET_FILTER":     filterRule,
	"BPF_CGROUP_EGRESS": filterRule,
	"TC_INGRESS":        filterRule,
	"TC_EGRESS":         filterRule,
	"XDP":               filterRule,
}

// fromDrops uses only the change over the window. The sensor's own totals run
// since it attached (and pinned maps can outlive the fault), so they are never
// read as a current problem.
func fromDrops(r *Report, in Input) {
	if in.Samples == nil {
		return
	}
	for _, a := range in.Agents {
		if a.Stale {
			continue
		}
		if a.DropInfo == nil || !a.DropInfo.Attached {
			why := "drop attribution is not running"
			if a.DropInfo != nil && a.DropInfo.Unavailable != "" {
				why += " (" + a.DropInfo.Unavailable + ")"
			}
			r.NotChecked = append(r.NotChecked, a.Node+": "+why)
			continue
		}
		delta, seconds, ok := dropWindow(in.Samples(a.Node))
		if !ok {
			r.NotChecked = append(r.NotChecked, a.Node+": drop reasons need two reports with drop counts before anything can be said")
			continue
		}
		if r.WindowSeconds < seconds {
			r.WindowSeconds = seconds
		}
		reasons := make([]string, 0, len(delta))
		for k := range delta {
			reasons = append(reasons, k)
		}
		sort.Strings(reasons)
		var other []string
		for _, reason := range reasons {
			n := delta[reason]
			if n < dropMin {
				continue
			}
			ru, known := dropRules[reason]
			if !known {
				other = append(other, fmt.Sprintf("%s +%d", reason, n))
				continue
			}
			// Network diagnostics already explains this from its own counter.
			if reason == "IP_RPFILTER" && hasFinding(in.NetDiag, a.Node, "reverse-path-drops") {
				continue
			}
			ev := []string{fmt.Sprintf("drop reason %s +%d in %.0f s (%.2f/s)", reason, n, seconds, float64(n)/seconds)}
			ev = append(ev, dropContext(a.DropInfo, reason)...)
			r.add(Explanation{
				ID: "drop-" + strings.ToLower(reason), Source: "drops", Node: a.Node, Subject: reason, Severity: netdiag.SeverityWarning,
				What: ru.what, HowWeKnow: ev, Timing: TimingWindow, Cause: ru.cause, Confidence: ru.confidence,
				Check: ru.check, Verify: "netractl netdiag explain   # this entry disappears once the reason stops rising", Note: ru.note + " " + noFixNote,
				redacted: Redacted{ID: "drop-" + strings.ToLower(reason), What: ru.what, Cause: ru.cause, Measurements: []Measurement{{Counter: safeCounterName(dropPrefix + reason), Increase: n}}},
			})
		}
		if len(other) > 0 {
			r.NotChecked = append(r.NotChecked, a.Node+": other drop reasons also rose and are not explained here (many are normal): "+strings.Join(other, ", "))
		}
	}
}

// dropWindow is the change per drop reason between the first and last sample.
// ok is false unless the first sample already had drop counts: otherwise a
// running total would look like an increase.
func dropWindow(s []models.TuningSample) (map[string]uint64, float64, bool) {
	if len(s) < 2 {
		return nil, 0, false
	}
	first, last := s[0], s[len(s)-1]
	seconds := last.At.Sub(first.At).Seconds()
	baseline := false
	for k := range first.Counters {
		baseline = baseline || strings.HasPrefix(k, dropPrefix)
	}
	if seconds <= 0 || !baseline {
		return nil, 0, false
	}
	out := map[string]uint64{}
	for k, end := range last.Counters {
		reason, ok := strings.CutPrefix(k, dropPrefix)
		// A reason absent at the start appeared with its first drop; a
		// counter that went backwards was reset and is left out.
		if start := first.Counters[k]; ok && end >= start {
			out[reason] = end - start
		}
	}
	return out, seconds, true
}

// dropContext names where the reason has been seen. These are running totals
// and say so.
func dropContext(d *models.DropInfoSummary, reason string) []string {
	var out []string
	flows := slices.Clone(d.Flows)
	sort.SliceStable(flows, func(i, j int) bool { return flows[i].Count > flows[j].Count })
	for _, f := range flows {
		if strings.TrimPrefix(f.Reason, "SKB_DROP_REASON_") != reason || f.Family == "" || len(out) >= maxDropFlows {
			continue
		}
		at := ""
		if f.Location != "" {
			at = " in " + f.Location
		}
		out = append(out, fmt.Sprintf("seen since the sensor started, not necessarily in this window: %s %s port %d -> %s port %d, %d packets%s", f.Proto, f.Src, f.SrcPort, f.Dst, f.DstPort, f.Count, at))
	}
	return out
}

func hasFinding(d netdiag.Report, node, id string) bool {
	for _, n := range d.Nodes {
		if n.Node == node {
			return slices.ContainsFunc(n.Findings, func(f netdiag.Finding) bool { return f.ID == id })
		}
	}
	return false
}
