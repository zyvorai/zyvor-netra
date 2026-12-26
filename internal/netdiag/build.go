// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package netdiag

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/zyvorai/netra/internal/models"
)

// SamplePrefix marks this package's counters inside a stored counter sample.
const SamplePrefix = "nd."

const (
	SeverityCritical = "critical"
	SeverityWarning  = "warning"

	// The thresholds below are heuristics chosen by us, not kernel limits.
	retransMinSegments = 1000
	retransWarn        = 2.0
	retransCritical    = 10.0
	zeroWindowRate     = 1.0
	criticalRate       = 10.0
	flapWarn           = 2
	flapCritical       = 10
	imbalanceMinCPUs   = 4
	imbalanceMinRate   = 10_000.0
	imbalanceShare     = 70.0
	tunnelOverheadV4   = 50 // VXLAN and Geneve without options, IPv4 underlay
	wireguardOverhead  = 60 // IPv4 underlay
)

// Commands are for the operator to run. Netra runs none of them.
type Commands struct {
	Check  string `json:"check,omitempty"`
	Fix    string `json:"fix,omitempty"`
	Verify string `json:"verify,omitempty"`
	Undo   string `json:"undo,omitempty"`
}

// Finding is one problem, the evidence for it and what to do.
type Finding struct {
	ID       string   `json:"id"`
	Severity string   `json:"severity"`
	Area     string   `json:"area"`
	Subject  string   `json:"subject,omitempty"`
	Title    string   `json:"title"`
	Evidence []string `json:"evidence"`
	Hint     string   `json:"hint"`
	Tradeoff string   `json:"tradeoff,omitempty"`
	Commands Commands `json:"commands"`
}

// NodeReport is one node's findings and what could not be read.
type NodeReport struct {
	Node          string    `json:"node"`
	Warming       bool      `json:"warming"`
	WindowSeconds float64   `json:"windowSeconds"`
	Findings      []Finding `json:"findings"`
	Unknown       []string  `json:"unknown"`
}

// Report is the answer for the cluster.
type Report struct {
	Nodes []NodeReport `json:"nodes"`
	// Cluster holds findings that belong to no node. ClusterUnknown names what
	// could not be listed.
	Cluster        []Finding `json:"cluster"`
	ClusterUnknown []string  `json:"clusterUnknown"`
	Limitations    []string  `json:"limitations"`
}

// Build evaluates every fresh node that reports a snapshot. samples returns the
// node's stored counters inside the requested window, oldest first.
func Build(agents []models.AgentStatus, samples func(node string) []models.TuningSample) Report {
	r := Report{Nodes: []NodeReport{}, Cluster: []Finding{}, ClusterUnknown: []string{}, Limitations: []string{
		"Read-only: Netra runs none of these commands and changes nothing.",
		"Counter evidence is the change over the window. A node is warming until it has sent two reports.",
		"Thresholds are starting points chosen by Netra, not measurements of your workload.",
		"Values describe the network namespace the agent runs in (the node's with hostNetwork), not each pod's.",
	}}
	for _, a := range agents {
		if a.Stale || a.NetDiag == nil {
			continue
		}
		n := node(a.Node, *a.NetDiag, samples(a.Node))
		n.Findings = append(n.Findings, dnsFindings(a.DNSHealth)...)
		r.Nodes = append(r.Nodes, n)
	}
	sort.Slice(r.Nodes, func(i, j int) bool { return r.Nodes[i].Node < r.Nodes[j].Node })
	return r
}

type window struct {
	delta   map[string]uint64
	seconds float64
}

// rate is per second over the window.
func (w window) rate(name string) float64 {
	if w.seconds <= 0 {
		return 0
	}
	return float64(w.delta[name]) / w.seconds
}

func (w window) evidence(name string) string {
	return fmt.Sprintf("%s +%d in %.0f s (%.2f/s)", name, w.delta[name], w.seconds, w.rate(name))
}

// windowOf leaves out a counter that is missing at either end or went backwards:
// it is never turned into a rate.
func windowOf(samples []models.TuningSample) window {
	w := window{delta: map[string]uint64{}}
	if len(samples) < 2 {
		return w
	}
	first, last := samples[0], samples[len(samples)-1]
	w.seconds = last.At.Sub(first.At).Seconds()
	if w.seconds <= 0 {
		return window{delta: w.delta}
	}
	for name, end := range last.Counters {
		key, ours := strings.CutPrefix(name, SamplePrefix)
		if start, ok := first.Counters[name]; ours && ok && end >= start {
			w.delta[key] = end - start
		}
	}
	return w
}

func node(name string, s models.NetDiagSnapshot, samples []models.TuningSample) NodeReport {
	w := windowOf(samples)
	n := NodeReport{Node: name, Warming: w.seconds <= 0, WindowSeconds: w.seconds, Findings: []Finding{}, Unknown: append([]string{}, s.Unknown...)}
	add := func(f Finding) { n.Findings = append(n.Findings, f) }
	for _, l := range s.Links {
		linkFindings(l, w, add)
	}
	for _, b := range s.Bonds {
		bondFindings(b, w, add)
	}
	mtuFindings(s, add)
	protocolFindings(s, w, add)
	imbalanceFinding(w, add)
	if c := s.Clock; c != nil && !c.Synced {
		add(Finding{
			ID: "clock-unsynchronised", Severity: SeverityWarning, Area: "time", Title: "The node's clock is not synchronised",
			Evidence: []string{"adjtimex reports TIME_ERROR", fmt.Sprintf("maximum error %d us", c.MaxErrorUS)},
			Hint:     "A drifting clock breaks TLS certificate checks, tokens and the order of events across nodes. Start or repair the node's NTP client and check that UDP/123 to its servers is allowed.",
			Tradeoff: "A large correction steps the clock, which can upset timers and databases: do it in a maintenance window.",
			Commands: Commands{Check: "timedatectl; chronyc tracking   # or: timedatectl timesync-status", Fix: "systemctl enable --now chronyd   # or systemd-timesyncd", Verify: "chronyc tracking   # Leap status: Normal", Undo: "systemctl disable --now chronyd"},
		})
	}
	rank := map[string]int{SeverityCritical: 0, SeverityWarning: 1}
	sort.SliceStable(n.Findings, func(i, j int) bool { return rank[n.Findings[i].Severity] < rank[n.Findings[j].Severity] })
	return n
}

func severityIf(critical bool) string {
	if critical {
		return SeverityCritical
	}
	return SeverityWarning
}

// quote makes a kernel-supplied interface name safe inside a shell command.
func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func linkFindings(l models.NetDiagLink, w window, add func(Finding)) {
	if l.Kind != "physical" {
		return
	}
	i := quote(l.Name)
	key := "link." + l.Name + "."
	if d := w.delta[key+"carrier_changes"]; d >= flapWarn {
		add(Finding{
			ID: "link-flapping", Severity: severityIf(d >= flapCritical), Area: "link", Subject: l.Name, Title: "Link " + l.Name + " is going up and down",
			Evidence: []string{w.evidence(key + "carrier_changes")},
			Hint:     "Check the cable or transceiver, the switch port's log, and energy-efficient Ethernet. Moving the cable to another port separates a port fault from a NIC fault.",
			Commands: Commands{Check: "ethtool " + i + "; dmesg -T | grep -i 'link is'", Verify: "cat /sys/class/net/" + i + "/carrier_changes   # should stop rising"},
		})
	}
	var bad []string
	var rate float64
	for _, c := range []string{"rx_crc_errors", "rx_frame_errors", "tx_carrier_errors"} {
		if w.delta[key+c] > 0 {
			bad = append(bad, w.evidence(key+c))
			rate += w.rate(key + c)
		}
	}
	if len(bad) > 0 {
		add(Finding{
			ID: "link-errors", Severity: severityIf(rate >= criticalRate), Area: "link", Subject: l.Name, Title: "Physical layer errors on " + l.Name,
			Evidence: bad,
			Hint:     "Frames are arriving or leaving damaged. This is usually the cable, transceiver, switch port or a duplex mismatch, not a kernel setting.",
			Commands: Commands{Check: "ethtool " + i + "; ethtool -S " + i + " | grep -iE 'err|crc'; ethtool -m " + i, Verify: "ip -s -s link show " + i + "   # error counters should stop rising"},
		})
	}
	if l.OperState != "up" {
		return
	}
	half := l.Duplex == "half"
	if !half && (l.SpeedMbps == 0 || l.SpeedMbps >= 1000) {
		return
	}
	title := "Link " + l.Name + " negotiated less than 1 Gb/s"
	hint := "Expected if the hardware or switch port is that slow. Otherwise check the cable (gigabit needs all four pairs) and that both ends autonegotiate."
	if half {
		title = "Link " + l.Name + " is half duplex"
		hint = "Half duplex on a modern link usually means one end has a forced speed or duplex and the other autonegotiates. Set both ends the same way, preferably autonegotiation."
	}
	ev := []string{"operstate up"}
	if l.SpeedMbps > 0 {
		ev = append(ev, fmt.Sprintf("speed %d Mb/s", l.SpeedMbps))
	}
	if l.Duplex != "" {
		ev = append(ev, "duplex "+l.Duplex)
	}
	add(Finding{
		ID: "link-negotiation", Severity: severityIf(half), Area: "link", Subject: l.Name, Title: title, Evidence: ev, Hint: hint,
		Tradeoff: "Restarting autonegotiation drops the link for a few seconds. Have console access if this is the management interface.",
		Commands: Commands{Check: "ethtool " + i, Fix: "ethtool -s " + i + " autoneg on", Verify: "ethtool " + i + " | grep -E 'Speed|Duplex'"},
	})
}

func bondFindings(b models.NetDiagBond, w window, add func(Finding)) {
	if len(b.Slaves) == 0 {
		return
	}
	check := "cat /proc/net/bonding/" + quote(b.Name)
	var down []string
	aggregators := map[string]bool{}
	for _, s := range b.Slaves {
		if !s.Up {
			down = append(down, s.Name)
		} else if s.AggregatorID != "" {
			aggregators[s.AggregatorID] = true
		}
		if key := "bond." + b.Name + "." + s.Name + ".link_failures"; w.delta[key] > 0 {
			add(Finding{
				ID: "bond-link-failures", Severity: SeverityWarning, Area: "bond", Subject: b.Name + "/" + s.Name, Title: "A member of " + b.Name + " is failing and recovering",
				Evidence: []string{w.evidence(key)},
				Hint:     "Check that member's cable, transceiver and switch port. The bond hides the outage but flows move each time.",
				Commands: Commands{Check: check, Verify: check + "   # Link Failure Count should stop rising"},
			})
		}
	}
	if len(down) > 0 {
		add(Finding{
			ID: "bond-member-down", Severity: severityIf(len(down) == len(b.Slaves)), Area: "bond", Subject: b.Name, Title: fmt.Sprintf("%d of %d members of %s are down", len(down), len(b.Slaves), b.Name),
			Evidence: []string{"MII Status down: " + strings.Join(down, ", "), "mode: " + b.Mode},
			Hint:     "Redundancy or bandwidth is reduced. Check the member's cable and switch port, and that the port is configured for this bond mode.",
			Commands: Commands{Check: check + "; ethtool " + quote(down[0]), Fix: "ip link set " + quote(down[0]) + " up", Verify: check, Undo: "ip link set " + quote(down[0]) + " down"},
		})
	}
	if len(aggregators) > 1 {
		add(Finding{
			ID: "bond-lacp-split", Severity: SeverityWarning, Area: "bond", Subject: b.Name, Title: "Members of " + b.Name + " are in different LACP aggregators",
			Evidence: []string{fmt.Sprintf("%d aggregator IDs among members that are up", len(aggregators))},
			Hint:     "Only one aggregator carries traffic. The switch ports are probably not in one LACP group, or their speeds differ. Fix the switch configuration.",
			Commands: Commands{Check: check + "   # compare Aggregator ID, partner MAC and speed", Verify: check},
		})
	}
}

func mtuFindings(s models.NetDiagSnapshot, add func(Finding)) {
	uplink, mtu := "", 0
	for _, l := range s.Links {
		if l.MTU > 0 && slices.Contains(s.DefaultLinks, l.Name) && (mtu == 0 || l.MTU < mtu) {
			uplink, mtu = l.Name, l.MTU
		}
	}
	if mtu == 0 {
		return
	}
	for _, l := range s.Links {
		overhead := 0
		switch l.Kind {
		case "vxlan", "geneve":
			overhead = tunnelOverheadV4
		case "wireguard":
			overhead = wireguardOverhead
		}
		// Cilium and Open vSwitch give their tunnel devices a large MTU on
		// purpose and limit packet size on the routes.
		if overhead == 0 || l.OperState == "down" || strings.HasPrefix(l.Name, "cilium_") || strings.Contains(l.Name, "_sys_") || l.MTU+overhead <= mtu {
			continue
		}
		i := quote(l.Name)
		add(Finding{
			ID: "tunnel-mtu", Severity: SeverityWarning, Area: "mtu", Subject: l.Name, Title: "MTU of " + l.Name + " leaves no room for encapsulation",
			Evidence: []string{fmt.Sprintf("%s MTU %d", l.Name, l.MTU), fmt.Sprintf("default route interface %s MTU %d", uplink, mtu), fmt.Sprintf("%s adds at least %d bytes", l.Kind, overhead)},
			Hint:     "Unless routes over this tunnel set a smaller MTU, full-size packets are fragmented or dropped: small requests work and large transfers hang. Lower the MTU in the CNI or tunnel configuration, or raise it on the whole underlay.",
			Tradeoff: "A change made with ip link is lost when the CNI recreates the interface; change the CNI's MTU to keep it.",
			Commands: Commands{Check: "ip -d link show " + i + "; ip route show dev " + i + "; ping -M do -s " + strconv.Itoa(mtu-overhead-28) + " <peer-on-the-tunnel>", Fix: fmt.Sprintf("ip link set dev %s mtu %d", i, mtu-overhead), Verify: "ip link show " + i, Undo: fmt.Sprintf("ip link set dev %s mtu %d", i, l.MTU)},
		})
	}
}

func protocolFindings(s models.NetDiagSnapshot, w window, add func(Finding)) {
	for _, c := range []struct{ id, name, title, hint string }{
		{"reassembly-failures", "Ip.ReasmFails", "IP fragments could not be reassembled", "Fragments are being lost or arriving too slowly. Find what sends large datagrams (large UDP, a tunnel over a smaller path) and lower its MTU or payload; check that firewalls pass fragments."},
		{"fragmentation-failures", "Ip.FragFails", "Packets were too big to send and could not be fragmented", "A packet with Don't Fragment set exceeded the next hop's MTU. Find the smallest MTU on the path and make the sender match it, and make sure ICMP 'fragmentation needed' is not filtered."},
	} {
		if w.delta[c.name] == 0 {
			continue
		}
		add(Finding{
			ID: c.id, Severity: severityIf(w.rate(c.name) >= criticalRate), Area: "mtu", Title: c.title, Evidence: []string{w.evidence(c.name)}, Hint: c.hint,
			Commands: Commands{Check: "ip -s link; ip route get <destination>; tracepath -n <destination>", Verify: "nstat -az IpReasmFails IpFragFails"},
		})
	}

	if sent := w.delta["Tcp.OutSegs"]; sent >= retransMinSegments {
		if pct := 100 * float64(w.delta["Tcp.RetransSegs"]) / float64(sent); pct >= retransWarn {
			add(Finding{
				ID: "tcp-retransmits", Severity: severityIf(pct >= retransCritical), Area: "tcp", Title: fmt.Sprintf("%.1f%% of TCP segments were retransmitted", pct),
				Evidence: []string{w.evidence("Tcp.RetransSegs"), w.evidence("Tcp.OutSegs")},
				Hint:     "Something between here and the peers is losing or delaying packets. Find which connections retransmit, then check the link, MTU and queue findings for that path. Raising buffers does not fix loss.",
				Commands: Commands{Check: "ss -tin state established | grep -B1 retrans; tc -s qdisc show", Verify: "nstat -az TcpRetransSegs TcpOutSegs"},
			})
		}
	}
	if name := "TcpExt.TCPToZeroWindowAdv"; w.rate(name) >= zeroWindowRate {
		add(Finding{
			ID: "tcp-zero-window", Severity: SeverityWarning, Area: "tcp", Title: "Local applications are not reading fast enough",
			Evidence: []string{w.evidence(name)},
			Hint:     "This node told senders to stop because receive buffers were full. Find the sockets with a large Recv-Q and look at that application: CPU limit, blocked consumer, slow disk.",
			Tradeoff: "A larger receive buffer only absorbs bursts; a consumer that is slower than its producer fills it again.",
			Commands: Commands{Check: "ss -tmp state established | awk '$1>0'", Verify: "nstat -az TcpExtTCPToZeroWindowAdv"},
		})
	}
	if name := "TcpExt.IPReversePathFilter"; w.delta[name] > 0 {
		ev := []string{w.evidence(name)}
		var strict []string
		for iface, v := range s.RPFilter {
			if v == 1 {
				strict = append(strict, iface)
			}
		}
		sort.Strings(strict)
		if len(strict) > 0 {
			ev = append(ev, "strict (rp_filter=1) on: "+strings.Join(strict, ", "))
		} else {
			ev = append(ev, "strict interfaces: none among those read; check veth and bridge interfaces")
		}
		target, undo := "<interface>", "sysctl -w net.ipv4.conf.<interface>.rp_filter=<old value>"
		if len(strict) > 0 {
			target, undo = strict[0], "sysctl -w "+quote("net/ipv4/conf/"+strict[0]+"/rp_filter=1")
		}
		add(Finding{
			ID: "reverse-path-drops", Severity: severityIf(w.rate(name) >= criticalRate), Area: "routing", Title: "Packets dropped by reverse-path filtering",
			Evidence: ev,
			Hint:     "A packet arrived on an interface the node would not use to reply to its source: asymmetric routing, several uplinks or a missing route. Fix the route; if the asymmetry is intended, use loose mode (2) on that interface.",
			Tradeoff: "Loose mode accepts more spoofed sources. The effective value is the larger of 'all' and the interface's own, and 2 beats 1.",
			Commands: Commands{Check: "ip route get <source> from <destination> iif <interface>; ip rule; ip route show table all", Fix: "sysctl -w " + quote("net/ipv4/conf/"+target+"/rp_filter=2"), Verify: "nstat -az TcpExtIPReversePathFilter", Undo: undo},
		})
	}
	if name := "conntrack.insert_failed"; w.delta[name] > 0 {
		add(Finding{
			ID: "conntrack-insert-failed", Severity: severityIf(w.rate(name) >= criticalRate), Area: "conntrack", Title: "New connections lost a conntrack insert",
			Evidence: []string{w.evidence(name)},
			Hint:     "Usually two packets raced for the same tuple: parallel A and AAAA DNS queries over one socket (seen as 5 s DNS delays), or SNAT choosing a port already in use under many connections to one destination. A full table is a separate finding in the tuning advisor.",
			Tradeoff: "NodeLocal DNSCache adds a component; fully random SNAT ports need a CNI or iptables option.",
			Commands: Commands{Check: "conntrack -S; iptables -t nat -S | grep -E 'MASQUERADE|SNAT'", Fix: "for DNS: add 'options single-request-reopen' to the pod dnsConfig, or run NodeLocal DNSCache\nfor SNAT: use --random-fully on the masquerade rule (CNI setting)", Verify: "conntrack -S | grep insert_failed", Undo: "remove the dnsConfig option or restore the CNI setting"},
		})
	}
}

// imbalanceFinding reports one CPU doing most of the receive work.
func imbalanceFinding(w window, add func(Finding)) {
	var total, top uint64
	topCPU, cpus := "", 0
	for name, v := range w.delta {
		cpu, ok := strings.CutSuffix(name, ".processed")
		cpu, isCPU := strings.CutPrefix(cpu, "cpu.")
		if !ok || !isCPU {
			continue
		}
		cpus++
		total += v
		if v > top || (v == top && cpu < topCPU) {
			top, topCPU = v, cpu
		}
	}
	if cpus < imbalanceMinCPUs || total == 0 || float64(total)/w.seconds < imbalanceMinRate {
		return
	}
	share := 100 * float64(top) / float64(total)
	if share < imbalanceShare {
		return
	}
	add(Finding{
		ID: "receive-cpu-imbalance", Severity: SeverityWarning, Area: "cpu", Subject: "cpu" + topCPU, Title: fmt.Sprintf("CPU %s does %.0f%% of the network receive work", topCPU, share),
		Evidence: []string{fmt.Sprintf("softnet processed %d of %d packets on CPU %s of %d, over %.0f s", top, total, topCPU, cpus, w.seconds)},
		Hint:     "One CPU will saturate before the node does. Spread NIC queues over CPUs (ethtool channels, irqbalance); with a single queue, enable RPS. One large flow cannot be spread.",
		Tradeoff: "RPS costs inter-processor interrupts and can raise latency. Changing channels may briefly reset the NIC.",
		Commands: Commands{Check: "grep -E 'CPU|eth|en|virtio' /proc/interrupts; ethtool -l <interface>", Fix: "ethtool -L <interface> combined <n>\necho <cpu-mask> > /sys/class/net/<interface>/queues/rx-0/rps_cpus", Verify: "cat /proc/net/softnet_stat   # first column per CPU", Undo: "ethtool -L <interface> combined <old n>\necho 0 > /sys/class/net/<interface>/queues/rx-0/rps_cpus"},
	})
}
