// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package tuning

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

const (
	SeverityCritical = "critical"
	SeverityWarning  = "warning"

	// criticalRate is the drop rate (events per second over the window) that
	// ranks a counter-based finding critical. A heuristic, not a kernel limit.
	criticalRate = 10.0
	// squeezeRate is the time_squeeze rate below which the softirq budget is
	// left alone: squeezes are normal under load. A healthy loopback transfer
	// with no drops reached 7/s on an idle 4-vCPU VM.
	squeezeRate = 10.0
	// synDropRate is the rate of otherwise unexplained ListenDrops that, with
	// SYN cookies off, points at the SYN queue.
	synDropRate = 1.0

	gaugeWarnPercent     = 80.0
	gaugeCriticalPercent = 90.0
	portWarnPercent      = 70.0
	trendPoints          = 40

	// Scopes.
	ScopeHost  = "host-wide"
	ScopeNetNS = "network namespace"
)

// Report is the advisor's answer for the cluster.
type Report struct {
	Nodes       []NodeReport `json:"nodes"`
	Limitations []string     `json:"limitations"`
}

// NodeReport is one node's packet path, gauges and ranked suggestions.
type NodeReport struct {
	Node          string       `json:"node"`
	Warming       bool         `json:"warming"`
	WindowSeconds float64      `json:"windowSeconds"`
	NetNS         string       `json:"netns"`
	ProcessScope  string       `json:"processScope"`
	Stages        []Stage      `json:"stages"`
	Gauges        []Gauge      `json:"gauges"`
	Suggestions   []Suggestion `json:"suggestions"`
	NotTunable    []NotTunable `json:"notTunable"`
	Unknown       []string     `json:"unknown"`
	Resets        []string     `json:"resets,omitempty"`
}

// Stage is one step of the packet path. Status is "drops", "ok", "warming" or
// "unknown" (no counter of this stage could be read).
type Stage struct {
	ID       string     `json:"id"`
	Label    string     `json:"label"`
	Status   string     `json:"status"`
	Drops    uint64     `json:"drops"`
	Rate     float64    `json:"perSecond"`
	Trend    []float64  `json:"trend,omitempty"`
	Counters []Evidence `json:"counters,omitempty"`
}

// Gauge is used-versus-limit. Known is false when either side is unreadable.
type Gauge struct {
	ID      string  `json:"id"`
	Label   string  `json:"label"`
	Stage   string  `json:"stage"`
	Used    uint64  `json:"used"`
	Limit   uint64  `json:"limit"`
	Percent float64 `json:"percent"`
	Known   bool    `json:"known"`
	Scope   string  `json:"scope"`
}

// Evidence is one measurement: a windowed delta, or a current value.
type Evidence struct {
	Name      string  `json:"name"`
	Delta     uint64  `json:"delta,omitempty"`
	PerSecond float64 `json:"perSecond,omitempty"`
	Value     string  `json:"value,omitempty"`
	Scope     string  `json:"scope"`
}

// Commands are for the operator to run. Netra runs none of them.
type Commands struct {
	Apply   string `json:"apply,omitempty"`
	Persist string `json:"persist,omitempty"`
	Verify  string `json:"verify,omitempty"`
	Undo    string `json:"undo,omitempty"`
}

// Suggestion is one change the evidence supports.
type Suggestion struct {
	ID       string `json:"id"`
	Rank     int    `json:"rank"`
	Severity string `json:"severity"`
	Stage    string `json:"stage"`
	Title    string `json:"title"`
	// Kind is sysctl, limit, nic or application.
	Kind      string     `json:"kind"`
	Tunable   string     `json:"tunable,omitempty"`
	Current   string     `json:"current"`
	Suggested string     `json:"suggested,omitempty"`
	Direction string     `json:"direction,omitempty"` // increase | decrease
	Evidence  []Evidence `json:"evidence"`
	Why       string     `json:"why"`
	Tradeoff  string     `json:"tradeoff"`
	Scope     string     `json:"scope"`
	Commands  Commands   `json:"commands"`

	score float64
}

// NotTunable is loss no sysctl or limit will fix.
type NotTunable struct {
	Stage    string     `json:"stage"`
	Title    string     `json:"title"`
	Why      string     `json:"why"`
	Evidence []Evidence `json:"evidence"`
}

// Sample turns a report into the cumulative counters the store keeps.
func Sample(r models.AgentReport) models.TuningSample {
	at := r.ObservedAt.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	c := map[string]uint64{}
	if r.Tuning != nil {
		for k, v := range r.Tuning.Counters {
			c[k] = v
		}
	}
	for _, q := range r.QdiscStats {
		if q.Drops > 0 {
			c["qdisc."+strings.TrimRight(q.Interface+"."+q.Kind+"."+q.Handle, ".")+".drops"] = q.Drops
		}
	}
	if r.DropInfo != nil && r.DropInfo.Attached {
		for reason, n := range r.DropInfo.Reasons {
			c["dropreason."+strings.TrimPrefix(reason, "SKB_DROP_REASON_")] = n
		}
	}
	var policy uint64
	for _, d := range r.PolicyDrops {
		policy += d.Packets
	}
	c["netra.policy_drops"] = policy
	return models.TuningSample{At: at, AgentStartedAt: r.AgentStartedAt.UTC(), Counters: c}
}

// delta returns end-start per counter. A counter that went backwards (reboot,
// wrap, a cleared map) is left out and named: it is never turned into a rate.
func delta(a, b models.TuningSample) (map[string]uint64, []string) {
	out := map[string]uint64{}
	var resets []string
	for name, end := range b.Counters {
		start, ok := a.Counters[name]
		// qdisc and drop-reason keys appear with their first drop.
		if !ok && !strings.HasPrefix(name, "qdisc.") && !strings.HasPrefix(name, "dropreason.") {
			continue
		}
		if end < start {
			resets = append(resets, name)
			continue
		}
		out[name] = end - start
	}
	sort.Strings(resets)
	return out, resets
}

type stageDef struct {
	id, label string
	match     func(string) bool
}

func names(n ...string) func(string) bool {
	return func(s string) bool { return slices.Contains(n, s) }
}

func nic(suffix ...string) func(string) bool {
	return func(s string) bool {
		for _, x := range suffix {
			if strings.HasPrefix(s, "nic.") && strings.HasSuffix(s, "."+x) {
				return true
			}
		}
		return false
	}
}

// stages is the packet path, NIC to application, then egress.
var stages = []stageDef{
	{"nic", "NIC receive", nic("rx_missed", "rx_fifo", "rx_dropped")},
	{"softirq", "Softirq backlog", names("softnet.dropped")},
	{"netfilter", "Firewall and conntrack", names("nf.drop", "nf.early_drop", "netra.policy_drops", "dropreason.NETFILTER_DROP")},
	{"ip", "IP and routing", names("Ip.InDiscards", "IpExt.InNoRoutes")},
	{"socket", "TCP/UDP sockets", names("Udp.RcvbufErrors", "Udp6.RcvbufErrors", "TcpExt.TCPBacklogDrop", "TcpExt.TCPRcvQDrop", "TcpExt.RcvPruned", "TcpExt.OfoPruned")},
	{"accept", "Accept queue", names("TcpExt.ListenDrops", "TcpExt.TCPReqQFullDrop")},
	{"app", "Application", func(string) bool { return false }},
	{"neighbour", "Neighbour table", names("arp.table_fulls", "ndisc.table_fulls")},
	{"egress", "Egress queue and NIC", func(s string) bool {
		return nic("tx_dropped")(s) || strings.HasPrefix(s, "qdisc.") || s == "Ip.OutDiscards" || s == "Udp.SndbufErrors" || s == "Udp6.SndbufErrors"
	}},
}

func scopeOfCounter(name string) string {
	for _, p := range []string{"TcpExt.", "Udp.", "Udp6.", "Ip.", "IpExt.", "qdisc."} {
		if strings.HasPrefix(name, p) {
			return ScopeNetNS
		}
	}
	return ScopeHost
}

func scopeOfSysctl(name string) string {
	switch {
	case name == "net.ipv4.tcp_mem" || name == "net.ipv4.udp_mem":
		return ScopeHost
	case strings.HasPrefix(name, "net.ipv4.neigh.") || strings.HasPrefix(name, "net.ipv6.neigh."):
		return ScopeHost
	case strings.HasPrefix(name, "net.ipv4.") || name == "net.core.somaxconn" || strings.HasPrefix(name, "net.netfilter.nf_conntrack_tcp_"):
		return ScopeNetNS
	}
	return ScopeHost
}

// Build evaluates every fresh node that reports a tuning snapshot. samples
// returns the node's stored counters inside the requested window.
func Build(agents []models.AgentStatus, samples func(node string) []models.TuningSample) Report {
	r := Report{Nodes: []NodeReport{}, Limitations: []string{
		"Read-only: Netra runs none of these commands and changes nothing.",
		"Counter evidence is the change over the window; lifetime totals never justify a suggestion.",
		"Suggested values and severity thresholds are starting points, not measurements of your workload: change one thing, then watch the counter.",
		"Values marked \"network namespace\" describe the namespace the agent runs in (the node's with hostNetwork). Pods have their own.",
	}}
	for _, a := range agents {
		if a.Stale || a.Tuning == nil {
			continue
		}
		r.Nodes = append(r.Nodes, Node(a.AgentReport, samples(a.Node)))
	}
	sort.SliceStable(r.Nodes, func(i, j int) bool {
		a, b := r.Nodes[i], r.Nodes[j]
		if len(a.Suggestions) != len(b.Suggestions) {
			return len(a.Suggestions) > len(b.Suggestions)
		}
		return a.Node < b.Node
	})
	return r
}

type node struct {
	rep     NodeReport
	t       models.TuningSnapshot
	a       models.AgentReport
	d       map[string]uint64
	seconds float64
}

// Node evaluates one node.
func Node(a models.AgentReport, samples []models.TuningSample) NodeReport {
	n := &node{a: a, d: map[string]uint64{}}
	if a.Tuning != nil {
		n.t = *a.Tuning
	}
	n.rep = NodeReport{Node: a.Node, Warming: true, NetNS: n.t.NetNS, ProcessScope: n.t.ProcessScope,
		Suggestions: []Suggestion{}, NotTunable: []NotTunable{}, Gauges: []Gauge{}, Unknown: append([]string{}, n.t.Unknown...)}
	if len(samples) >= 2 {
		first, last := samples[0], samples[len(samples)-1]
		if s := last.At.Sub(first.At).Seconds(); s > 0 {
			n.d, n.rep.Resets = delta(first, last)
			n.seconds, n.rep.Warming, n.rep.WindowSeconds = s, false, s
		}
	}
	n.buildStages(samples)
	n.gauges()
	n.softirq()
	n.nicRing()
	n.conntrack()
	n.sockets()
	n.listen()
	n.neighbour()
	n.files()
	n.ports()
	n.notTunable()
	sort.SliceStable(n.rep.Suggestions, func(i, j int) bool { return n.rep.Suggestions[i].score > n.rep.Suggestions[j].score })
	for i := range n.rep.Suggestions {
		n.rep.Suggestions[i].Rank = i + 1
	}
	return n.rep
}

func (n *node) buildStages(samples []models.TuningSample) {
	current := map[string]uint64{}
	if len(samples) > 0 {
		current = samples[len(samples)-1].Counters
	}
	keys := make([]string, 0, len(current))
	for k := range current {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, def := range stages {
		st := Stage{ID: def.id, Label: def.label, Status: "unknown"}
		for _, k := range keys {
			// The always-present policy total does not prove netfilter was read.
			if !def.match(k) {
				continue
			}
			if st.Status == "unknown" && k != "netra.policy_drops" {
				st.Status = "ok"
			}
			if v := n.d[k]; v > 0 {
				st.Status = "drops"
				st.Drops += v
				st.Counters = append(st.Counters, n.counter(k))
			}
		}
		if n.rep.Warming && st.Status != "unknown" {
			st.Status = "warming"
		}
		if n.seconds > 0 {
			st.Rate = float64(st.Drops) / n.seconds
		}
		st.Trend = trend(samples, def.match)
		n.rep.Stages = append(n.rep.Stages, st)
	}
}

// trend is the stage's drop rate per interval, merged to at most trendPoints.
func trend(samples []models.TuningSample, match func(string) bool) []float64 {
	if len(samples) < 3 {
		return nil
	}
	step := max(1, (len(samples)-1+trendPoints-1)/trendPoints)
	var out []float64
	for i := 0; i+1 < len(samples); i += step {
		j := min(i+step, len(samples)-1)
		d, _ := delta(samples[i], samples[j])
		var sum uint64
		for k, v := range d {
			if match(k) {
				sum += v
			}
		}
		if s := samples[j].At.Sub(samples[i].At).Seconds(); s > 0 {
			out = append(out, float64(sum)/s)
		}
	}
	return out
}

func (n *node) counter(name string) Evidence {
	e := Evidence{Name: name, Delta: n.d[name], Scope: scopeOfCounter(name)}
	if n.seconds > 0 {
		e.PerSecond = float64(e.Delta) / n.seconds
	}
	return e
}

// rising returns evidence for the named counters that grew in the window.
func (n *node) rising(keys ...string) (ev []Evidence, rate float64) {
	for _, k := range keys {
		if n.d[k] > 0 {
			e := n.counter(k)
			ev = append(ev, e)
			rate += e.PerSecond
		}
	}
	return ev, rate
}

func (n *node) value(name string) (uint64, bool) {
	v, ok := n.t.Values[name]
	return v, ok
}

func (n *node) sysctl(name string) (uint64, bool) {
	v, err := strconv.ParseUint(n.t.Sysctls[name], 10, 64)
	return v, err == nil
}

func (n *node) triple(name string) ([3]uint64, bool) {
	var out [3]uint64
	f := strings.Fields(n.t.Sysctls[name])
	if len(f) != 3 {
		return out, false
	}
	for i := range out {
		v, err := strconv.ParseUint(f[i], 10, 64)
		if err != nil {
			return out, false
		}
		out[i] = v
	}
	return out, true
}

func (n *node) evidenceValue(name string, v uint64, scope string) Evidence {
	return Evidence{Name: name, Value: strconv.FormatUint(v, 10), Scope: scope}
}

func (n *node) gauge(id, label, stage string, used uint64, usedOK bool, limit uint64, limitOK bool, scope string) Gauge {
	g := Gauge{ID: id, Label: label, Stage: stage, Scope: scope, Known: usedOK && limitOK && limit > 0}
	if usedOK {
		g.Used = used
	}
	if limitOK {
		g.Limit = limit
	}
	if g.Known {
		g.Percent = float64(used) * 100 / float64(limit)
	}
	n.rep.Gauges = append(n.rep.Gauges, g)
	return g
}

func (n *node) find(id string) (Gauge, bool) {
	for _, g := range n.rep.Gauges {
		if g.ID == id && g.Known {
			return g, true
		}
	}
	return Gauge{}, false
}

func (n *node) gauges() {
	pair := func(id, label, stage, value, sysctl, scope string) {
		u, uok := n.value(value)
		l, lok := n.sysctl(sysctl)
		n.gauge(id, label, stage, u, uok, l, lok, scope)
	}
	pair("conntrack", "Conntrack entries", "netfilter", "conntrack.count", "net.netfilter.nf_conntrack_max", ScopeNetNS)
	mem, memOK := n.triple("net.ipv4.tcp_mem")
	u, uok := n.value("tcp.mem_pages")
	n.gauge("tcp_memory", "TCP memory vs pressure (pages)", "socket", u, uok, mem[1], memOK, ScopeHost)
	pair("time_wait", "TIME_WAIT sockets", "socket", "tcp.time_wait", "net.ipv4.tcp_max_tw_buckets", ScopeNetNS)
	busiest, bok := n.value("ports.busiest_destination")
	lo, hi, rok := parseRange(n.t.Sysctls["net.ipv4.ip_local_port_range"])
	n.gauge("ports", "Ephemeral ports (busiest destination)", "app", busiest, bok, hi-lo+1, rok, ScopeNetNS)
	pair("files", "Open file handles", "app", "file.allocated", "fs.file-max", ScopeHost)
	var top models.TuningProcessFD
	if len(n.t.Processes) > 0 {
		top = n.t.Processes[0]
	}
	label := "Fullest process fd table"
	if top.Comm != "" {
		label += " (" + top.Comm + ")"
	}
	scope := ScopeHost
	if n.t.ProcessScope != "host" {
		scope = "agent's PID namespace only"
	}
	// Without the host PID namespace only the agent's own processes are seen,
	// which says nothing about the node: unknown, not low.
	n.gauge("process_fd", label, "app", top.Open, top.Limit > 0 && n.t.ProcessScope == "host", top.Limit, top.Limit > 0 && n.t.ProcessScope == "host", scope)
	pair("arp", "IPv4 neighbour entries", "neighbour", "arp.entries", "net.ipv4.neigh.default.gc_thresh3", ScopeHost)
	pair("ndisc", "IPv6 neighbour entries", "neighbour", "ndisc.entries", "net.ipv6.neigh.default.gc_thresh3", ScopeHost)
	if q := n.a.ListenQueues; q != nil && q.Unavailable == "" && len(q.Top) > 0 {
		t := q.Top[0]
		for _, e := range q.Top {
			if uint64(e.Queue)*(uint64(t.Max)+1) > uint64(t.Queue)*(uint64(e.Max)+1) {
				t = e
			}
		}
		n.gauge("accept_queue", fmt.Sprintf("Fullest accept queue (port %d)", t.Port), "accept", uint64(t.Queue), true, uint64(t.Max)+1, true, ScopeNetNS)
	}
}

// grow doubles cur, raising it to at least floor and capping at ceiling. It
// returns false when cur is already at the ceiling.
func grow(cur, floor, ceiling uint64) (uint64, bool) {
	if cur >= ceiling {
		return 0, false
	}
	return min(max(cur*2, floor), ceiling), true
}

func severityFor(rate float64) string {
	if rate >= criticalRate {
		return SeverityCritical
	}
	return SeverityWarning
}

func severityForPercent(p float64) string {
	if p >= gaugeCriticalPercent {
		return SeverityCritical
	}
	return SeverityWarning
}

func (n *node) add(s Suggestion, weight float64) {
	s.score = min(weight, 999)
	if s.Severity == SeverityCritical {
		s.score += 1000
	}
	if s.Current == "" {
		s.Current = "unknown"
	}
	if s.Scope == ScopeNetNS && s.Kind == "sysctl" {
		s.Tradeoff += " Applies to the node's network namespace; a pod has its own value (pod securityContext.sysctls)."
	}
	n.rep.Suggestions = append(n.rep.Suggestions, s)
}

type change struct{ key, from, to string }

// sysctlCommands renders runtime, persistent, verify and undo forms. Each
// suggestion gets its own sysctl.d file, so undo is removing that file.
func sysctlCommands(id, watch string, changes ...change) Commands {
	file := "/etc/sysctl.d/90-netra-" + id + ".conf"
	var apply, lines, verify, undo []string
	for _, c := range changes {
		apply = append(apply, fmt.Sprintf("sudo sysctl -w %s=%s", c.key, quote(c.to)))
		lines = append(lines, c.key+" = "+c.to)
		verify = append(verify, "sysctl "+c.key)
		undo = append(undo, fmt.Sprintf("sudo sysctl -w %s=%s", c.key, quote(c.from)))
	}
	if watch != "" {
		verify = append(verify, watch)
	}
	return Commands{
		Apply:   strings.Join(apply, "\n"),
		Persist: fmt.Sprintf("printf '%%s\\n' '%s' | sudo tee %s\nsudo sysctl -p %s", strings.Join(lines, "' '"), file, file),
		Verify:  strings.Join(verify, "\n"),
		Undo:    "sudo rm -f " + file + "\n" + strings.Join(undo, "\n"),
	}
}

func quote(v string) string {
	if strings.ContainsAny(v, " \t") {
		return "'" + v + "'"
	}
	return v
}

// scalar adds a single-value sysctl increase. When the current value is
// unreadable no command is offered; at the ceiling the advice says so.
func (n *node) scalar(s Suggestion, weight float64, floor, ceiling uint64, watch string) {
	s.Kind, s.Scope = "sysctl", scopeOfSysctl(s.Tunable)
	cur, ok := n.sysctl(s.Tunable)
	if ok {
		s.Current = strconv.FormatUint(cur, 10)
		if next, ok := grow(cur, floor, ceiling); ok {
			s.Direction, s.Suggested = "increase", strconv.FormatUint(next, 10)
			s.Commands = sysctlCommands(s.ID, watch, change{s.Tunable, s.Current, s.Suggested})
		} else {
			s.Kind = "application"
			s.Why += fmt.Sprintf(" %s is already %d, at or above the advisor's ceiling: raising it further is unlikely to help, so look for the bottleneck behind it.", s.Tunable, cur)
			s.Commands.Verify = watch
		}
	} else {
		s.Why += " The current value is unreadable, so no value is proposed."
		s.Commands.Verify = "sysctl " + s.Tunable
	}
	n.add(s, weight)
}

func (n *node) softirq() {
	if ev, rate := n.rising("softnet.dropped"); len(ev) > 0 {
		n.scalar(Suggestion{ID: "netdev-max-backlog", Severity: severityFor(rate), Stage: "softirq", Tunable: "net.core.netdev_max_backlog",
			Title: "Per-CPU input backlog is overflowing", Evidence: ev,
			Why:      "netdev_max_backlog is the most packets queued on the input side while the kernel cannot keep up; softnet_stat counted packets dropped there.",
			Tradeoff: "A longer queue holds more memory and adds latency under sustained overload. If one CPU takes all the drops, spread interrupts or enable RPS instead."},
			rate, 2000, 65536, "awk '{print $2}' /proc/net/softnet_stat  # hex drops per CPU; should stop rising")
	}
	ev, rate := n.rising("softnet.time_squeeze")
	if len(ev) == 0 || rate < squeezeRate {
		return
	}
	s := Suggestion{ID: "netdev-budget", Severity: SeverityWarning, Stage: "softirq", Kind: "sysctl", Tunable: "net.core.netdev_budget", Scope: ScopeHost,
		Title: "Softirq polling keeps running out of budget", Evidence: ev,
		Why:      "A NAPI polling cycle ends after netdev_budget packets or netdev_budget_usecs microseconds; time_squeeze counts cycles that ended with work left.",
		Tradeoff: "More time in softirq delays application threads on the same CPU. Without rising drops or latency, leaving it is reasonable."}
	b, bok := n.sysctl("net.core.netdev_budget")
	u, uok := n.sysctl("net.core.netdev_budget_usecs")
	if bok {
		s.Current = strconv.FormatUint(b, 10)
	}
	nb, ok1 := grow(b, 600, 1200)
	nu, ok2 := grow(u, 4000, 16000)
	if bok && uok && ok1 && ok2 {
		s.Direction, s.Suggested = "increase", strconv.FormatUint(nb, 10)
		s.Commands = sysctlCommands(s.ID, "awk '{print $3}' /proc/net/softnet_stat  # hex time_squeeze per CPU",
			change{"net.core.netdev_budget", s.Current, s.Suggested},
			change{"net.core.netdev_budget_usecs", strconv.FormatUint(u, 10), strconv.FormatUint(nu, 10)})
	} else {
		s.Why += " The budget is unreadable or already large, so no value is proposed."
	}
	n.add(s, rate)
}

func (n *node) nicRing() {
	for _, key := range sortedKeys(n.d) {
		name, ok := strings.CutPrefix(key, "nic.")
		if !ok {
			continue
		}
		iface, ok := strings.CutSuffix(name, ".rx_missed")
		if !ok {
			iface, ok = strings.CutSuffix(name, ".rx_fifo")
			if !ok || n.d["nic."+iface+".rx_missed"] > 0 {
				continue
			}
		}
		ev, rate := n.rising("nic."+iface+".rx_missed", "nic."+iface+".rx_fifo")
		if len(ev) == 0 {
			continue
		}
		s := Suggestion{ID: "nic-ring-" + iface, Severity: severityFor(rate), Stage: "nic", Kind: "nic", Tunable: "rx ring of " + iface, Scope: ScopeHost,
			Title: "NIC " + iface + " is losing packets before the kernel reads them", Evidence: ev,
			Why:      "Missed or FIFO errors mean the NIC had no free receive descriptor. This is a ring size or interrupt problem: no sysctl reaches it.",
			Tradeoff: "Bigger rings use more DMA memory and can add latency; some drivers reset the link when the size changes."}
		for _, r := range n.t.Rings {
			if r.Interface != iface {
				continue
			}
			s.Current = strconv.FormatUint(uint64(r.RXCurrent), 10)
			if r.RXCurrent < r.RXMax {
				to := strconv.FormatUint(uint64(min(max(r.RXCurrent*2, 1), r.RXMax)), 10)
				s.Direction, s.Suggested = "increase", to
				s.Commands = Commands{
					Apply:   fmt.Sprintf("sudo ethtool -G %s rx %s", iface, to),
					Persist: fmt.Sprintf("# systemd-networkd .link file: [Link] RxBufferSize=%s\n# NetworkManager: nmcli connection modify <name> ethtool.ring-rx %s\n# ifupdown (Alpine, Debian): post-up ethtool -G %s rx %s", to, to, iface, to),
					Verify:  fmt.Sprintf("ethtool -g %s\ncat /sys/class/net/%s/statistics/rx_missed_errors  # should stop rising", iface, iface),
					Undo:    fmt.Sprintf("sudo ethtool -G %s rx %s  # and remove the persistent line", iface, s.Current),
				}
			} else {
				s.Why += " The ring is already at the hardware maximum: spread interrupts across queues and CPUs (ethtool -l, /proc/interrupts)."
			}
		}
		if s.Suggested == "" && s.Current == "" {
			s.Why += " The ring size could not be read; check ethtool -g " + iface + "."
			s.Commands.Verify = "ethtool -g " + iface + "\nethtool -S " + iface
		}
		n.add(s, rate)
	}
}

func (n *node) conntrack() {
	g, ok := n.find("conntrack")
	if !ok || g.Percent < gaugeWarnPercent {
		return
	}
	ev := []Evidence{n.evidenceValue("nf_conntrack_count", g.Used, ScopeNetNS), n.evidenceValue("nf_conntrack_max", g.Limit, ScopeHost)}
	drops, _ := n.rising("nf.drop", "nf.early_drop")
	ev = append(ev, drops...)
	s := Suggestion{ID: "nf-conntrack-max", Severity: severityForPercent(g.Percent), Stage: "netfilter", Tunable: "net.netfilter.nf_conntrack_max",
		Title: fmt.Sprintf("Conntrack table is %.0f%% full", g.Percent), Evidence: ev,
		Why:      "When the table is full, packets that would create a new entry are dropped.",
		Tradeoff: "Every entry is unswappable kernel memory (see the nf_conntrack line in slabtop). Raise the hash size (nf_conntrack_buckets) with it, or lookups slow down."}
	n.scalar(s, g.Percent, 262144, 4194304, "cat /proc/sys/net/netfilter/nf_conntrack_count")

	if t, ok := n.sysctl("net.netfilter.nf_conntrack_tcp_timeout_established"); ok && t > 86400 {
		key := "net.netfilter.nf_conntrack_tcp_timeout_established"
		n.add(Suggestion{ID: "nf-conntrack-established-timeout", Severity: SeverityWarning, Stage: "netfilter", Kind: "sysctl", Tunable: key, Scope: scopeOfSysctl(key),
			Title: "Idle connections are tracked for a long time", Current: strconv.FormatUint(t, 10), Suggested: "86400", Direction: "decrease",
			Evidence: append(slices.Clone(ev[:2]), n.evidenceValue(key, t, scopeOfSysctl(key))),
			Why:      "With the table filling up, a shorter established timeout frees entries of connections that went away without closing.",
			Tradeoff: "A connection idle for longer than the timeout, with no TCP keepalive, loses its entry and may then be blocked or lose NAT.",
			Commands: sysctlCommands("nf-conntrack-established-timeout", "cat /proc/sys/net/netfilter/nf_conntrack_count", change{key, strconv.FormatUint(t, 10), "86400"})}, g.Percent-1)
	}
}

// memoryRaise proposes 1.5x a three-value page sysctl, unless the node's
// memory is unknown or the new maximum would exceed a quarter of it.
func (n *node) memoryRaise(s Suggestion, weight float64) {
	s.Kind, s.Scope = "sysctl", ScopeHost
	v, ok := n.triple(s.Tunable)
	total, tok := n.value("mem.total_bytes")
	page, pok := n.value("mem.page_size")
	if ok {
		s.Current = n.t.Sysctls[s.Tunable]
	}
	next := [3]uint64{v[0] * 3 / 2, v[1] * 3 / 2, v[2] * 3 / 2}
	if ok && tok && pok && next[2]*page <= total/4 {
		s.Direction, s.Suggested = "increase", fmt.Sprintf("%d %d %d", next[0], next[1], next[2])
		s.Commands = sysctlCommands(s.ID, "cat /proc/net/sockstat", change{s.Tunable, s.Current, s.Suggested})
	} else {
		s.Why += " No value is proposed: node memory or the current setting is unknown, or a larger one would exceed a quarter of RAM. Reduce socket count or buffer sizes instead."
		s.Commands.Verify = "cat /proc/net/sockstat"
	}
	n.add(s, weight)
}

func (n *node) sockets() {
	udpRecv, rate := n.rising("Udp.RcvbufErrors", "Udp6.RcvbufErrors")
	if len(udpRecv) > 0 {
		n.scalar(Suggestion{ID: "rmem-max", Severity: severityFor(rate), Stage: "socket", Tunable: "net.core.rmem_max",
			Title: "UDP receive buffers are overflowing", Evidence: udpRecv,
			Why:      "rmem_max caps what an application can request with SO_RCVBUF. It only helps applications that ask for more (others get rmem_default) and only if the reader can catch up after a burst.",
			Tradeoff: "Each socket may then hold more kernel memory, and a slow reader is noticed later. Restart or reconfigure the application so it requests the larger buffer."},
			rate, 4<<20, 64<<20, "nstat -az UdpRcvbufErrors  # should stop rising")
	}
	// A full neighbour table fails sends with the same ENOBUFS, so the counter
	// says nothing about the send buffer then; neighbour() covers the cause.
	full, _ := n.rising("arp.table_fulls", "ndisc.table_fulls")
	if ev, rate := n.rising("Udp.SndbufErrors", "Udp6.SndbufErrors"); len(ev) > 0 && len(full) == 0 {
		n.scalar(Suggestion{ID: "wmem-max", Severity: severityFor(rate), Stage: "egress", Tunable: "net.core.wmem_max",
			Title: "UDP send buffers are filling", Evidence: ev,
			Why:      "wmem_max caps what an application can request with SO_SNDBUF. A sender outpacing the egress queue will fill any buffer, so check qdisc drops too.",
			Tradeoff: "More kernel memory per socket and more queueing delay."},
			rate, 4<<20, 64<<20, "nstat -az UdpSndbufErrors")
	}

	pressureEv, pRate := n.rising("TcpExt.TCPMemoryPressures", "TcpExt.TCPAbortOnMemory")
	g, gok := n.find("tcp_memory")
	over := gok && g.Used >= g.Limit
	if over {
		pressureEv = append(pressureEv, n.evidenceValue("sockstat TCP mem (pages)", g.Used, ScopeHost), n.evidenceValue("tcp_mem pressure (pages)", g.Limit, ScopeHost))
	}
	if len(pressureEv) > 0 {
		sev := severityFor(pRate)
		if over {
			sev = SeverityCritical
		}
		n.memoryRaise(Suggestion{ID: "tcp-mem", Severity: sev, Stage: "socket", Tunable: "net.ipv4.tcp_mem", Title: "TCP is under memory pressure", Evidence: pressureEv,
			Why:      "tcp_mem is min, pressure and max in pages for all TCP sockets together. Above pressure the kernel shrinks buffers.",
			Tradeoff: "Memory given to TCP is not available to applications; on a node with memory limits this can cause OOM kills."}, pRate+50)
	}
	if ev, rate := n.rising("Udp.MemErrors"); len(ev) > 0 {
		n.memoryRaise(Suggestion{ID: "udp-mem", Severity: severityFor(rate), Stage: "socket", Tunable: "net.ipv4.udp_mem", Title: "UDP is out of protocol memory", Evidence: ev,
			Why: "udp_mem limits, in pages, what all UDP sockets may queue.", Tradeoff: "More unswappable kernel memory."}, rate)
	}

	// Only discarded data justifies a change. PruneCalled and TCPRcvCollapsed
	// also rise in healthy bulk transfers that lose nothing, so they are shown
	// as context and neither trigger nor rank the suggestion.
	ev, rate := n.rising("TcpExt.TCPBacklogDrop", "TcpExt.TCPRcvQDrop", "TcpExt.RcvPruned", "TcpExt.OfoPruned")
	// Under memory pressure larger buffers make things worse.
	if len(ev) > 0 && len(pressureEv) == 0 {
		context, _ := n.rising("TcpExt.PruneCalled", "TcpExt.TCPRcvCollapsed")
		n.tcpRmem(append(ev, context...), rate)
	}

	if ev, rate := n.rising("TcpExt.TCPTimeWaitOverflow"); len(ev) > 0 {
		n.scalar(Suggestion{ID: "tcp-max-tw-buckets", Severity: SeverityWarning, Stage: "socket", Tunable: "net.ipv4.tcp_max_tw_buckets",
			Title: "TIME_WAIT table is overflowing", Evidence: ev,
			Why:      "Above this count new TIME_WAIT sockets are destroyed at once, which loses the protection TIME_WAIT gives against late segments.",
			Tradeoff: "Each TIME_WAIT socket holds a little memory. Connection reuse in the application removes the cause."},
			rate, 262144, 2097152, "nstat -az TcpExtTCPTimeWaitOverflow")
	}
}

func (n *node) tcpRmem(ev []Evidence, rate float64) {
	s := Suggestion{ID: "tcp-rmem", Severity: severityFor(rate), Stage: "socket", Kind: "sysctl", Tunable: "net.ipv4.tcp_rmem", Scope: ScopeNetNS,
		Title: "TCP receive queues are being pruned or dropping", Evidence: ev,
		Why:      "The third tcp_rmem value caps receive-buffer autotuning. Pruning, collapsing and backlog drops mean data did not fit; a slow reader causes the same.",
		Tradeoff: "Per-connection memory can grow up to the new maximum. No effect on sockets that set SO_RCVBUF themselves."}
	v, ok := n.triple(s.Tunable)
	if ok {
		s.Current = n.t.Sysctls[s.Tunable]
		if next, ok := grow(v[2], 6<<20, 32<<20); ok {
			s.Direction, s.Suggested = "increase", fmt.Sprintf("%d %d %d", v[0], v[1], next)
			s.Commands = sysctlCommands(s.ID, "nstat -az TcpExtPruneCalled TcpExtTCPBacklogDrop\nss -tm  # per-socket memory", change{s.Tunable, s.Current, s.Suggested})
		} else {
			s.Why += " The maximum is already large: look at the application reading too slowly."
		}
	}
	n.add(s, rate)
}

func (n *node) listen() {
	overflow, rate := n.rising("TcpExt.ListenOverflows")
	if len(overflow) > 0 {
		overflow2, _ := n.rising("TcpExt.ListenDrops")
		n.acceptQueue(append(overflow, overflow2...), rate)
	}
	// A cookie answers the request, so only drops can make this critical.
	syn, _ := n.rising("TcpExt.TCPReqQFullDrop", "TcpExt.TCPReqQFullDoCookies")
	_, synRate := n.rising("TcpExt.TCPReqQFullDrop")
	cookies, cookiesOK := n.sysctl("net.ipv4.tcp_syncookies")
	cookiesOff := cookiesOK && cookies == 0
	title := "Half-open (SYN) queue is full"
	why := "tcp_max_syn_backlog limits, per listener, connection requests not yet acknowledged by the client. somaxconn and the application's backlog cap it too. A SYN flood produces the same counters."
	// With cookies off the kernel also refuses new peers once the SYN queue is
	// three quarters full, counting only ListenDrops.
	if cookiesOff && n.seconds > 0 && n.d["TcpExt.ListenDrops"] > n.d["TcpExt.ListenOverflows"] {
		extra := float64(n.d["TcpExt.ListenDrops"]-n.d["TcpExt.ListenOverflows"]) / n.seconds
		if extra >= synDropRate {
			if len(syn) == 0 {
				title = "Connection requests are dropped with SYN cookies off"
				why += " With SYN cookies off, a filling SYN queue drops requests that only ListenDrops counts; other causes of ListenDrops are possible."
			}
			syn = append(syn, n.counter("TcpExt.ListenDrops"))
			synRate += extra
		}
	}
	if len(syn) == 0 {
		return
	}
	n.scalar(Suggestion{ID: "tcp-max-syn-backlog", Severity: severityFor(synRate), Stage: "accept", Tunable: "net.ipv4.tcp_max_syn_backlog",
		Title: title, Evidence: syn, Why: why,
		Tradeoff: "Each request holds memory, and a larger queue does not stop a flood."},
		synRate, 4096, 65536, "nstat -az TcpExtListenDrops TcpExtTCPReqQFullDrop TcpExtTCPReqQFullDoCookies")
	if cookiesOff {
		key := "net.ipv4.tcp_syncookies"
		n.add(Suggestion{ID: "tcp-syncookies", Severity: SeverityWarning, Stage: "accept", Kind: "sysctl", Tunable: key, Scope: scopeOfSysctl(key),
			Title: "SYN cookies are off while the SYN queue overflows", Current: "0", Suggested: "1", Direction: "increase", Evidence: syn,
			Why:      "With cookies the kernel can still answer when the SYN queue is full.",
			Tradeoff: "A fallback, not capacity: connections made through cookies can lose TCP options.",
			Commands: sysctlCommands("tcp-syncookies", "nstat -az TcpExtSyncookiesSent", change{key, "0", "1"})}, synRate)
	}
}

// acceptQueue decides between somaxconn and the application's own backlog,
// using the listen-queue sampler when it has seen a full listener.
func (n *node) acceptQueue(ev []Evidence, rate float64) {
	somax, ok := n.sysctl("net.core.somaxconn")
	var short *models.ListenQueueEntry
	capped := false
	if q := n.a.ListenQueues; q != nil && ok {
		for i := range q.Top {
			e := &q.Top[i]
			if e.PeakPct < 100 {
				continue
			}
			if uint64(e.Max) < somax {
				short = e
			} else {
				capped = true
			}
		}
	}
	if short != nil {
		n.add(Suggestion{ID: "app-listen-backlog", Severity: severityFor(rate), Stage: "accept", Kind: "application", Tunable: fmt.Sprintf("listen() backlog of port %d", short.Port), Scope: ScopeNetNS,
			Title: fmt.Sprintf("Listener on port %d has a backlog below somaxconn", short.Port), Current: strconv.FormatUint(uint64(short.Max), 10), Suggested: strconv.FormatUint(somax, 10), Direction: "increase",
			Evidence: append(slices.Clone(ev), n.evidenceValue(fmt.Sprintf("port %d deepest sampled queue", short.Port), uint64(short.Peak), ScopeNetNS), n.evidenceValue("net.core.somaxconn", somax, ScopeNetNS)),
			Why:      "The queue length is the smaller of the application's listen() argument and somaxconn. Here the application's value is the smaller one, so raising somaxconn alone changes nothing for it.",
			Tradeoff: "A longer queue only absorbs bursts; a slow accept loop still overflows. Change the application's backlog setting and restart it.",
			Commands: Commands{Verify: fmt.Sprintf("ss -ltn 'sport = :%d'  # Send-Q is the backlog\nnstat -az TcpExtListenOverflows", short.Port)}}, rate+1)
		if !capped {
			return
		}
	}
	n.scalar(Suggestion{ID: "somaxconn", Severity: severityFor(rate), Stage: "accept", Tunable: "net.core.somaxconn",
		Title: "Accept queues are overflowing", Evidence: ev,
		Why:      "somaxconn is the upper limit of every listen() backlog. The application must be restarted to get a longer queue, and its own backlog argument must be at least as large.",
		Tradeoff: "Longer queues turn fast failures into waiting connections. Fix a slow accept loop first."},
		rate, 4096, 65535, "ss -ltn\nnstat -az TcpExtListenOverflows")
}

func (n *node) neighbour() {
	for _, f := range []struct{ fam, id, gauge, counter, label string }{
		{"ipv4", "neigh-gc-thresh", "arp", "arp.table_fulls", "IPv4"},
		{"ipv6", "neigh6-gc-thresh", "ndisc", "ndisc.table_fulls", "IPv6"},
	} {
		ev, rate := n.rising(f.counter)
		g, ok := n.find(f.gauge)
		full := ok && g.Percent >= gaugeCriticalPercent
		if len(ev) == 0 && !full {
			continue
		}
		if ok {
			ev = append(ev, n.evidenceValue(f.label+" neighbour entries", g.Used, ScopeHost))
		}
		sev := severityFor(rate)
		if len(ev) > 0 && n.d[f.counter] > 0 {
			sev = SeverityCritical
		}
		prefix := "net." + f.fam + ".neigh.default.gc_thresh"
		s := Suggestion{ID: f.id, Severity: sev, Stage: "neighbour", Kind: "sysctl", Tunable: prefix + "3", Scope: ScopeHost,
			Title: f.label + " neighbour table is at its limit", Evidence: ev,
			Why:      "gc_thresh3 is the most non-permanent neighbour entries allowed; past it, new neighbours cannot be resolved. gc_thresh1 and 2 control when entries are collected.",
			Tradeoff: "A little kernel memory per entry. A very large number of neighbours can also point to a subnet that is too wide."}
		var changes []change
		for i := 1; i <= 3; i++ {
			key := prefix + strconv.Itoa(i)
			v, ok := n.sysctl(key)
			next, grew := grow(v, 0, 1<<20)
			if !ok || !grew {
				changes = nil
				break
			}
			changes = append(changes, change{key, strconv.FormatUint(v, 10), strconv.FormatUint(next, 10)})
		}
		if changes != nil {
			s.Current, s.Suggested, s.Direction = changes[2].from, changes[2].to, "increase"
			s.Commands = sysctlCommands(s.ID, "ip -s neigh | head\ncat /proc/net/stat/arp_cache  # table_fulls (hex)", changes...)
		}
		n.add(s, rate+50)
	}
}

func (n *node) files() {
	if g, ok := n.find("files"); ok && g.Percent >= gaugeWarnPercent {
		n.scalar(Suggestion{ID: "fs-file-max", Severity: severityForPercent(g.Percent), Stage: "app", Tunable: "fs.file-max",
			Title:    fmt.Sprintf("System file handles are %.0f%% used", g.Percent),
			Evidence: []Evidence{n.evidenceValue("file-nr allocated", g.Used, ScopeHost), n.evidenceValue("fs.file-max", g.Limit, ScopeHost)},
			Why:      "At file-max, opening any file or socket on the node fails with ENFILE.",
			Tradeoff: "Allows more kernel memory to be used for open files. Check for a descriptor leak first."},
			g.Percent, g.Limit*2, 1<<26, "cat /proc/sys/fs/file-nr")
	}
	if n.t.ProcessScope != "host" {
		return
	}
	for _, p := range n.t.Processes {
		if p.Limit == 0 || p.Open*100 < p.Limit*uint64(gaugeWarnPercent) {
			continue
		}
		pct := float64(p.Open) * 100 / float64(p.Limit)
		next := strconv.FormatUint(max(p.Limit*2, 65536), 10)
		comm := safeName(p.Comm)
		s := Suggestion{ID: "nofile-" + comm, Severity: severityForPercent(pct), Stage: "app", Kind: "limit", Tunable: "LimitNOFILE of " + comm, Scope: ScopeHost,
			Title: fmt.Sprintf("%s (pid %d) has used %.0f%% of its open-file limit", comm, p.PID, pct), Current: strconv.FormatUint(p.Limit, 10), Suggested: next, Direction: "increase",
			Evidence: []Evidence{n.evidenceValue("open file descriptors", p.Open, ScopeHost), n.evidenceValue("soft limit (nofile)", p.Limit, ScopeHost)},
			Why:      "At the limit, accept() and connect() fail with EMFILE. This is a per-process limit, not a sysctl.",
			Tradeoff: "A leak just takes longer to show. Software that uses select() cannot handle descriptors above 1023.",
			Commands: Commands{
				Apply:   fmt.Sprintf("sudo prlimit --pid %d --nofile=%s:%s  # this process only, until it restarts", p.PID, next, next),
				Persist: fmt.Sprintf("# systemd service: sudo systemctl edit <unit>\n[Service]\nLimitNOFILE=%s\n# login sessions: /etc/security/limits.d/90-netra.conf\n<user> soft nofile %s\n<user> hard nofile %s\n# containers: set the runtime's ulimit", next, next, next),
				Verify:  fmt.Sprintf("grep 'open files' /proc/%d/limits\nls /proc/%d/fd | wc -l", p.PID, p.PID),
				Undo:    fmt.Sprintf("sudo prlimit --pid %d --nofile=%d  # sets soft and hard; then remove the drop-in and restart the service", p.PID, p.Limit),
			}}
		if open, ok := n.sysctl("fs.nr_open"); ok {
			if v, _ := strconv.ParseUint(next, 10, 64); v > open {
				s.Why += fmt.Sprintf(" The new value exceeds fs.nr_open (%d), which must be raised first.", open)
			}
		}
		n.add(s, pct)
		break // the fullest one; the next shows once this is fixed
	}
}

func safeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, s)
	if s == "" {
		return "process"
	}
	return s
}

func (n *node) ports() {
	g, ok := n.find("ports")
	if !ok || g.Percent < portWarnPercent {
		return
	}
	lo, hi, _ := parseRange(n.t.Sysctls["net.ipv4.ip_local_port_range"])
	key := "net.ipv4.ip_local_port_range"
	s := Suggestion{ID: "ip-local-port-range", Severity: severityForPercent(g.Percent), Stage: "app", Kind: "sysctl", Tunable: key, Scope: ScopeNetNS,
		Title: fmt.Sprintf("Ephemeral ports to one destination are %.0f%% used", g.Percent), Current: n.t.Sysctls[key],
		Evidence: []Evidence{n.evidenceValue("sockets to the busiest destination", g.Used, ScopeNetNS), n.evidenceValue("ports in range", g.Limit, ScopeNetNS)},
		Why:      "A client can hold at most one port per range entry toward one remote address and port; then connect() fails.",
		Tradeoff: "The wider range can collide with services that listen on high ports: list them in net.ipv4.ip_local_reserved_ports. Connection reuse removes the cause."}
	if lo > 10240 || hi < 65535 {
		to := fmt.Sprintf("%d %d", min(lo, 10240), 65535)
		s.Direction, s.Suggested = "increase", to
		s.Commands = sysctlCommands(s.ID, "ss -tan | awk '{print $5}' | sort | uniq -c | sort -rn | head", change{key, s.Current, to})
	} else {
		s.Kind = "application"
		s.Why += " The range is already wide: use connection pooling or more destination addresses."
	}
	n.add(s, g.Percent)
}

// notTunable lists loss that no sysctl or limit fixes.
func (n *node) notTunable() {
	add := func(stage, title, why string, keys ...string) {
		if ev, _ := n.rising(keys...); len(ev) > 0 {
			n.rep.NotTunable = append(n.rep.NotTunable, NotTunable{Stage: stage, Title: title, Why: why, Evidence: ev})
		}
	}
	add("netfilter", "Dropped by Netra policy", "A deny or rate rule matched. Change the rule if it is wrong; see the Drops page.", "netra.policy_drops")
	add("netfilter", "Dropped by a firewall rule", "netfilter dropped these (nftables, iptables or a NetworkPolicy). No sysctl changes a rule verdict.", "dropreason.NETFILTER_DROP")
	add("netfilter", "Dropped by a BPF or socket filter", "A program or filter returned a drop verdict.", "dropreason.SOCKET_FILTER", "dropreason.BPF_CGROUP_EGRESS", "dropreason.TC_INGRESS", "dropreason.TC_EGRESS", "dropreason.XDP")
	add("ip", "No route or IP discard", "Check routes, MTU and addressing. Buffers do not help.", "IpExt.InNoRoutes", "Ip.InDiscards", "Ip.OutDiscards", "dropreason.IP_OUTNOROUTES", "dropreason.IP_INNOROUTES")
	add("ip", "Reverse-path filter", "rp_filter is doing what it is set to do. Check for asymmetric routing before loosening it: it is a security control.", "dropreason.IP_RPFILTER")
	add("ip", "Checksum or MTU errors", "Corrupt or oversized packets: check the link, offloads and MTU.", "dropreason.IP_CSUM", "dropreason.TCP_CSUM", "dropreason.UDP_CSUM", "dropreason.PKT_TOO_BIG")
	add("socket", "No socket listening", "Nothing is bound to the destination port.", "dropreason.NO_SOCKET")
	if g, ok := n.find("conntrack"); !ok || g.Percent < gaugeWarnPercent {
		add("netfilter", "Conntrack insert drops with room in the table", "The table is not near its limit now, so a larger one is not indicated. Look for insert clashes or a burst between samples.", "nf.drop", "nf.early_drop")
	}
	for _, k := range sortedKeys(n.d) {
		switch {
		case strings.HasPrefix(k, "qdisc."):
			add("egress", "Dropped by the traffic-control queue", "A qdisc limit, shaper or active queue management (fq_codel drops on purpose). Inspect tc -s qdisc show; this is not a sysctl.", k)
		case strings.HasPrefix(k, "nic.") && strings.HasSuffix(k, ".rx_dropped"):
			add("nic", "Interface receive drops", "rx_dropped also counts frames nothing wanted (unknown protocol or VLAN). Check ethtool -S before changing anything.", k)
		case strings.HasPrefix(k, "nic.") && strings.HasSuffix(k, ".tx_dropped"):
			add("egress", "Interface transmit drops", "Check link state, driver statistics (ethtool -S) and the peer of a virtual device.", k)
		}
	}
}

func sortedKeys(m map[string]uint64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
