// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package tuning

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

// host is a fixture node: files are relative to the root Collect reads.
type host map[string]string

func netstat(tcpext map[string]int) string {
	var head, val []string
	for _, k := range netCounters["TcpExt"] {
		head, val = append(head, k), append(val, fmt.Sprint(tcpext[k]))
	}
	return "TcpExt: " + strings.Join(head, " ") + "\nTcpExt: " + strings.Join(val, " ") + "\n"
}

func snmp(rcv, snd, mem, inNoRoutes int) string {
	return fmt.Sprintf("Udp: RcvbufErrors SndbufErrors MemErrors\nUdp: %d %d %d\nIpExt: InNoRoutes\nIpExt: %d\n", rcv, snd, mem, inNoRoutes)
}

func statTable(cols string, rows ...string) string {
	return cols + "\n" + strings.Join(rows, "\n") + "\n"
}

// quiet is a healthy node: every source readable, nothing near a limit.
func quiet() host {
	h := host{
		"proc/net/softnet_stat":      "0000ff 00000000 00000000\n0000ff 00000000 00000000\n",
		"proc/net/netstat":           netstat(nil),
		"proc/net/snmp":              snmp(0, 0, 0, 0),
		"proc/net/stat/nf_conntrack": statTable("entries insert_failed drop early_drop", "00000064 00000000 00000000 00000000"),
		"proc/net/stat/arp_cache":    statTable("entries table_fulls", "00000010 00000000"),
		"proc/net/stat/ndisc_cache":  statTable("entries table_fulls", "00000004 00000000"),
		"proc/net/sockstat":          "TCP: inuse 5 orphan 0 tw 10 alloc 8 mem 100\nUDP: inuse 2 mem 3\n",
		"proc/net/tcp":               tcpTable(3),
		"proc/meminfo":               "MemTotal:       16384000 kB\n",
		"proc/2/comm":                "kthreadd\n",
		"proc/900/comm":              "server\n",
		"proc/900/limits":            "Max open files            1024                 4096                 files\n",
		"proc/900/fd/0":              "",
		"sys/class/net/eth0/device":  "",
		"sys/class/net/eth0/statistics/rx_missed_errors": "0\n",
		"sys/class/net/eth0/statistics/rx_fifo_errors":   "0\n",
		"sys/class/net/eth0/statistics/rx_dropped":       "0\n",
		"sys/class/net/eth0/statistics/tx_dropped":       "0\n",
	}
	for k, v := range map[string]string{
		"net/core/netdev_max_backlog": "1000", "net/core/netdev_budget": "300", "net/core/netdev_budget_usecs": "2000",
		"net/core/rmem_max": "212992", "net/core/wmem_max": "212992", "net/core/somaxconn": "4096",
		"net/ipv4/tcp_rmem": "4096\t131072\t6291456", "net/ipv4/tcp_mem": "10000 20000 30000", "net/ipv4/udp_mem": "10000 20000 30000",
		"net/ipv4/tcp_max_syn_backlog": "1024", "net/ipv4/tcp_syncookies": "1", "net/ipv4/tcp_max_tw_buckets": "16384",
		"net/ipv4/ip_local_port_range":   "32768 60999",
		"net/netfilter/nf_conntrack_max": "1000", "net/netfilter/nf_conntrack_count": "100",
		"net/netfilter/nf_conntrack_tcp_timeout_established": "432000",
		"net/ipv4/neigh/default/gc_thresh1":                  "128", "net/ipv4/neigh/default/gc_thresh2": "512", "net/ipv4/neigh/default/gc_thresh3": "1024",
		"net/ipv6/neigh/default/gc_thresh1": "128", "net/ipv6/neigh/default/gc_thresh2": "512", "net/ipv6/neigh/default/gc_thresh3": "1024",
		"fs/file-max": "100000", "fs/file-nr": "1000 0 100000", "fs/nr_open": "1048576",
	} {
		h["proc/sys/"+k] = v + "\n"
	}
	return h
}

// tcpTable has n established sockets to one destination.
func tcpTable(n int) string {
	var b strings.Builder
	b.WriteString("  sl  local_address rem_address   st\n")
	for i := range n {
		fmt.Fprintf(&b, "%d: 0100007F:%04X 0200007F:1F90 01\n", i, 32768+i)
	}
	return b.String()
}

func (h host) with(kv ...string) host {
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "-" {
			delete(h, kv[i])
			continue
		}
		h[kv[i]] = kv[i+1]
	}
	return h
}

func (h host) collect(t *testing.T) models.TuningSnapshot {
	t.Helper()
	root := t.TempDir()
	for name, body := range h {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return Collect(root)
}

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// eval collects before and after, 100s apart, and evaluates the node.
func eval(t *testing.T, before, after host, edit ...func(a, b *models.AgentReport)) NodeReport {
	t.Helper()
	s1, s2 := before.collect(t), after.collect(t)
	a := models.AgentReport{Node: "n1", ObservedAt: t0, Tuning: &s1}
	b := models.AgentReport{Node: "n1", ObservedAt: t0.Add(100 * time.Second), Tuning: &s2}
	for _, f := range edit {
		f(&a, &b)
	}
	return Node(b, []models.TuningSample{Sample(a), Sample(b)})
}

func ids(r NodeReport) []string {
	var out []string
	for _, s := range r.Suggestions {
		out = append(out, s.ID)
	}
	slices.Sort(out)
	return out
}

func TestNoEvidenceNoSuggestion(t *testing.T) {
	r := eval(t, quiet(), quiet())
	if len(r.Suggestions) != 0 || len(r.NotTunable) != 0 {
		t.Fatalf("healthy node: suggestions %v, notTunable %+v", ids(r), r.NotTunable)
	}
	for _, s := range r.Stages {
		if s.Status == "drops" {
			t.Fatalf("stage %s reports drops", s.ID)
		}
	}
}

// Lifetime totals that do not move are not evidence.
func TestLifetimeTotalsAloneDoNotSuggest(t *testing.T) {
	old := func() host {
		return quiet().with(
			"proc/net/softnet_stat", "0000ff 0000ffff 0000ffff\n",
			"proc/net/netstat", netstat(map[string]int{"ListenOverflows": 9000, "ListenDrops": 9000, "PruneCalled": 50, "TCPReqQFullDrop": 7, "TCPMemoryPressures": 3, "TCPTimeWaitOverflow": 4}),
			"proc/net/snmp", snmp(500, 500, 500, 500),
			"sys/class/net/eth0/statistics/rx_missed_errors", "1000\n",
		)
	}
	if r := eval(t, old(), old()); len(r.Suggestions) != 0 {
		t.Fatalf("got %v", ids(r))
	}
}

func TestCounterResetIsNotEvidence(t *testing.T) {
	r := eval(t, quiet().with("proc/net/snmp", snmp(500, 0, 0, 0)), quiet().with("proc/net/snmp", snmp(3, 0, 0, 0)))
	if len(r.Suggestions) != 0 || !slices.Contains(r.Resets, "Udp.RcvbufErrors") {
		t.Fatalf("suggestions %v resets %v", ids(r), r.Resets)
	}
}

func TestWarmingHasNoCounterSuggestions(t *testing.T) {
	s := quiet().with("proc/net/snmp", snmp(500, 0, 0, 0)).collect(t)
	rep := models.AgentReport{Node: "n1", ObservedAt: t0, Tuning: &s}
	r := Node(rep, []models.TuningSample{Sample(rep)})
	if !r.Warming || len(r.Suggestions) != 0 {
		t.Fatalf("warming=%v %v", r.Warming, ids(r))
	}
}

func TestRules(t *testing.T) {
	ct := func(count string, extra ...string) host {
		return quiet().with(append([]string{"proc/sys/net/netfilter/nf_conntrack_count", count}, extra...)...)
	}
	cases := []struct {
		name          string
		after         host
		id, suggested string
		direction     string
	}{
		{"softnet drops", quiet().with("proc/net/softnet_stat", "0000ff 00000064 00000000\n"), "netdev-max-backlog", "2000", "increase"},
		{"time squeeze", quiet().with("proc/net/softnet_stat", "0000ff 00000000 00000800\n"), "netdev-budget", "600", "increase"},
		{"udp receive", quiet().with("proc/net/snmp", snmp(50, 0, 0, 0)), "rmem-max", "4194304", "increase"},
		{"udp send", quiet().with("proc/net/snmp", snmp(0, 50, 0, 0)), "wmem-max", "4194304", "increase"},
		{"udp memory", quiet().with("proc/net/snmp", snmp(0, 0, 9, 0)), "udp-mem", "15000 30000 45000", "increase"},
		{"tcp prune", quiet().with("proc/net/netstat", netstat(map[string]int{"RcvPruned": 20})), "tcp-rmem", "4096 131072 12582912", "increase"},
		{"tcp memory", quiet().with("proc/net/netstat", netstat(map[string]int{"TCPMemoryPressures": 2})), "tcp-mem", "15000 30000 45000", "increase"},
		{"time wait", quiet().with("proc/net/netstat", netstat(map[string]int{"TCPTimeWaitOverflow": 2})), "tcp-max-tw-buckets", "262144", "increase"},
		{"listen overflow", quiet().with("proc/net/netstat", netstat(map[string]int{"ListenOverflows": 30, "ListenDrops": 30})), "somaxconn", "8192", "increase"},
		{"syn queue", quiet().with("proc/net/netstat", netstat(map[string]int{"TCPReqQFullDrop": 30})), "tcp-max-syn-backlog", "4096", "increase"},
		{"conntrack full", ct("950", "proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established", "3600"), "nf-conntrack-max", "262144", "increase"},
		{"arp full", quiet().with("proc/net/stat/arp_cache", statTable("entries table_fulls", "00000400 00000005")), "neigh-gc-thresh", "2048", "increase"},
		{"ndisc full", quiet().with("proc/net/stat/ndisc_cache", statTable("entries table_fulls", "00000400 00000005")), "neigh6-gc-thresh", "2048", "increase"},
		{"file handles", quiet().with("proc/sys/fs/file-nr", "90000 0 100000"), "fs-file-max", "200000", "increase"},
		{"ports", quiet().with("proc/sys/net/ipv4/ip_local_port_range", "32768 32771"), "ip-local-port-range", "10240 65535", "increase"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := eval(t, quiet(), c.after)
			i := slices.IndexFunc(r.Suggestions, func(s Suggestion) bool { return s.ID == c.id })
			if i < 0 || len(r.Suggestions) != 1 {
				t.Fatalf("want only %s, got %v", c.id, ids(r))
			}
			s := r.Suggestions[i]
			if s.Suggested != c.suggested || s.Direction != c.direction || len(s.Evidence) == 0 || s.Why == "" || s.Tradeoff == "" || s.Scope == "" || s.Rank != 1 {
				t.Fatalf("%+v", s)
			}
			for _, cmd := range []string{s.Commands.Apply, s.Commands.Persist, s.Commands.Verify, s.Commands.Undo} {
				if cmd == "" {
					t.Fatalf("missing command: %+v", s.Commands)
				}
			}
			if !strings.Contains(s.Commands.Persist, "/etc/sysctl.d/90-netra-"+c.id+".conf") || !strings.Contains(s.Commands.Undo, "rm -f") {
				t.Fatalf("persist/undo: %+v", s.Commands)
			}
		})
	}
}

func TestConntrackAlsoSuggestsShorterEstablishedTimeout(t *testing.T) {
	r := eval(t, quiet(), quiet().with("proc/sys/net/netfilter/nf_conntrack_count", "850"))
	i := slices.IndexFunc(r.Suggestions, func(s Suggestion) bool { return s.ID == "nf-conntrack-established-timeout" })
	if i < 0 {
		t.Fatalf("got %v", ids(r))
	}
	s := r.Suggestions[i]
	if s.Direction != "decrease" || s.Current != "432000" || s.Suggested != "86400" || !strings.Contains(s.Commands.Undo, "=432000") {
		t.Fatalf("%+v", s)
	}
}

func TestSynCookiesOff(t *testing.T) {
	off := func() host { return quiet().with("proc/sys/net/ipv4/tcp_syncookies", "0") }
	r := eval(t, off(), off().with("proc/net/netstat", netstat(map[string]int{"TCPReqQFullDrop": 5})))
	if !slices.Contains(ids(r), "tcp-syncookies") {
		t.Fatalf("got %v", ids(r))
	}
}

// Counter patterns seen under real load (docs/tuning-advisor.md) that must not
// turn into the wrong advice.
func TestCountersThatLoseNothingSuggestNothing(t *testing.T) {
	for name, after := range map[string]host{
		"prune and collapse without drops": quiet().with("proc/net/netstat", netstat(map[string]int{"PruneCalled": 1000, "TCPRcvCollapsed": 1000})),
		"time_squeeze at 7/s":              quiet().with("proc/net/softnet_stat", "0000ff 00000000 000002bc\n"),
		"ListenDrops with cookies on":      quiet().with("proc/net/netstat", netstat(map[string]int{"ListenDrops": 2000})),
	} {
		if got := ids(eval(t, quiet(), after)); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestSendErrorsFromFullNeighbourTableAreNotABufferProblem(t *testing.T) {
	r := eval(t, quiet(), quiet().with("proc/net/snmp", snmp(0, 184, 0, 0),
		"proc/net/stat/arp_cache", statTable("entries table_fulls", "00000400 000000b8")))
	if got := ids(r); !slices.Equal(got, []string{"neigh-gc-thresh"}) {
		t.Fatalf("got %v", got)
	}
}

func TestSynSeverityAndSilentDrops(t *testing.T) {
	// Every request was answered with a cookie: worth a look, nothing lost.
	r := eval(t, quiet(), quiet().with("proc/net/netstat", netstat(map[string]int{"TCPReqQFullDoCookies": 5000})))
	if len(r.Suggestions) != 1 || r.Suggestions[0].Severity != SeverityWarning {
		t.Fatalf("cookies: %+v", r.Suggestions)
	}
	// Cookies off: the kernel counts these only as ListenDrops.
	off := func() host { return quiet().with("proc/sys/net/ipv4/tcp_syncookies", "0") }
	r = eval(t, off(), off().with("proc/net/netstat", netstat(map[string]int{"ListenDrops": 2000})))
	if got := ids(r); !slices.Equal(got, []string{"tcp-max-syn-backlog", "tcp-syncookies"}) {
		t.Fatalf("cookies off: %v", got)
	}
	// Accept-queue overflows count in both counters and are not SYN drops.
	r = eval(t, off(), off().with("proc/net/netstat", netstat(map[string]int{"ListenDrops": 2000, "ListenOverflows": 2000})))
	if got := ids(r); !slices.Equal(got, []string{"somaxconn"}) {
		t.Fatalf("overflow: %v", got)
	}
}

func TestNICRing(t *testing.T) {
	after := quiet().with("sys/class/net/eth0/statistics/rx_missed_errors", "400\n")
	r := eval(t, quiet(), after, func(_, b *models.AgentReport) {
		b.Tuning.Rings = []models.TuningRing{{Interface: "eth0", RXCurrent: 512, RXMax: 4096}}
	})
	if len(r.Suggestions) != 1 || r.Suggestions[0].Suggested != "1024" || r.Suggestions[0].Commands.Apply != "sudo ethtool -G eth0 rx 1024" {
		t.Fatalf("%+v", r.Suggestions)
	}
	// At the hardware maximum, or unreadable: no ring value is invented.
	for _, rings := range [][]models.TuningRing{{{Interface: "eth0", RXCurrent: 4096, RXMax: 4096}}, nil} {
		r = eval(t, quiet(), after, func(_, b *models.AgentReport) { b.Tuning.Rings = rings })
		if len(r.Suggestions) != 1 || r.Suggestions[0].Suggested != "" || r.Suggestions[0].Commands.Apply != "" {
			t.Fatalf("%+v", r.Suggestions)
		}
	}
}

func TestProcessLimit(t *testing.T) {
	busy := quiet().with("proc/900/limits", "Max open files            4                    4096                 files\n",
		"proc/900/fd/1", "", "proc/900/fd/2", "", "proc/900/fd/3", "")
	r := eval(t, quiet(), busy)
	if len(r.Suggestions) != 1 || r.Suggestions[0].ID != "nofile-server" || r.Suggestions[0].Kind != "limit" || !strings.Contains(r.Suggestions[0].Commands.Persist, "LimitNOFILE=65536") {
		t.Fatalf("%+v", r.Suggestions)
	}
	// Without the host PID namespace the fd gauge is unknown, not low.
	r = eval(t, quiet(), busy.with("proc/2/comm", "-"))
	i := slices.IndexFunc(r.Gauges, func(g Gauge) bool { return g.ID == "process_fd" })
	if len(r.Suggestions) != 0 || r.Gauges[i].Known || r.ProcessScope != "agent-only" || r.NetNS != "unknown" {
		t.Fatalf("%v %+v %s %s", ids(r), r.Gauges[i], r.ProcessScope, r.NetNS)
	}
}

func TestApplicationBacklogBelowSomaxconn(t *testing.T) {
	over := quiet().with("proc/net/netstat", netstat(map[string]int{"ListenOverflows": 30}))
	queue := func(max uint32) func(a, b *models.AgentReport) {
		return func(_, b *models.AgentReport) {
			b.ListenQueues = &models.ListenQueueSummary{Top: []models.ListenQueueEntry{{Port: 8443, Queue: max, Max: max, Peak: max + 1, PeakPct: 100}}}
		}
	}
	if got := ids(eval(t, quiet(), over, queue(128))); !slices.Equal(got, []string{"app-listen-backlog"}) {
		t.Fatalf("small backlog: %v", got)
	}
	if got := ids(eval(t, quiet(), over, queue(4096))); !slices.Equal(got, []string{"somaxconn"}) {
		t.Fatalf("backlog at somaxconn: %v", got)
	}
}

func TestUnreadableIsUnknownNotZero(t *testing.T) {
	bare := host{"proc/net/snmp": snmp(0, 0, 0, 0)}
	r := eval(t, bare, bare)
	if len(r.Suggestions) != 0 {
		t.Fatalf("%v", ids(r))
	}
	for _, g := range r.Gauges {
		if g.Known {
			t.Fatalf("gauge %s known from nothing", g.ID)
		}
	}
	for _, s := range r.Stages {
		if (s.ID == "softirq" || s.ID == "nic" || s.ID == "accept") && s.Status != "unknown" {
			t.Fatalf("stage %s = %s", s.ID, s.Status)
		}
	}
	for _, want := range []string{"softnet_stat", "net.core.somaxconn", "nf_conntrack_count"} {
		if !slices.Contains(r.Unknown, want) {
			t.Fatalf("unknown lacks %s: %v", want, r.Unknown)
		}
	}
}

func TestUnreadableCurrentValueOffersNoCommand(t *testing.T) {
	h := func() host { return quiet().with("proc/sys/net/core/rmem_max", "-") }
	r := eval(t, h(), h().with("proc/net/snmp", snmp(50, 0, 0, 0)))
	if len(r.Suggestions) != 1 || r.Suggestions[0].Current != "unknown" || r.Suggestions[0].Suggested != "" || r.Suggestions[0].Commands.Apply != "" {
		t.Fatalf("%+v", r.Suggestions)
	}
}

func TestMemoryRaiseRefusedWhenNodeIsSmall(t *testing.T) {
	small := func() host { return quiet().with("proc/meminfo", "MemTotal: 100000 kB\n") }
	r := eval(t, small(), small().with("proc/net/netstat", netstat(map[string]int{"TCPMemoryPressures": 2})))
	if len(r.Suggestions) != 1 || r.Suggestions[0].Suggested != "" {
		t.Fatalf("%+v", r.Suggestions)
	}
}

func TestPolicyAndQdiscDropsAreNotTunable(t *testing.T) {
	r := eval(t, quiet(), quiet(), func(a, b *models.AgentReport) {
		a.DropInfo = &models.DropInfoSummary{Attached: true}
		b.DropInfo = &models.DropInfoSummary{Attached: true, Reasons: map[string]uint64{"NETFILTER_DROP": 40}}
		b.PolicyDrops = []models.PolicyDropStat{{Packets: 7}}
		b.QdiscStats = []models.QdiscStat{{Interface: "eth0", Kind: "fq_codel", Drops: 12}}
	})
	if len(r.Suggestions) != 0 {
		t.Fatalf("%v", ids(r))
	}
	var titles []string
	for _, x := range r.NotTunable {
		titles = append(titles, x.Title)
	}
	for _, want := range []string{"Dropped by Netra policy", "Dropped by a firewall rule", "Dropped by the traffic-control queue"} {
		if !slices.Contains(titles, want) {
			t.Fatalf("missing %q in %v", want, titles)
		}
	}
}

func TestCriticalOutranksWarningAndTrend(t *testing.T) {
	r := eval(t, quiet(), quiet().with("proc/net/snmp", snmp(5, 5000, 0, 0)))
	if len(r.Suggestions) != 2 || r.Suggestions[0].ID != "wmem-max" || r.Suggestions[0].Severity != SeverityCritical || r.Suggestions[1].Rank != 2 {
		t.Fatalf("%+v", r.Suggestions)
	}
	var samples []models.TuningSample
	for i := range 4 {
		samples = append(samples, models.TuningSample{At: t0.Add(time.Duration(i) * 10 * time.Second), Counters: map[string]uint64{"softnet.dropped": uint64(i * i * 10)}})
	}
	n := Node(models.AgentReport{Node: "n"}, samples)
	i := slices.IndexFunc(n.Stages, func(s Stage) bool { return s.ID == "softirq" })
	if got := n.Stages[i].Trend; !slices.Equal(got, []float64{1, 3, 5}) || n.Stages[i].Status != "drops" {
		t.Fatalf("%+v", n.Stages[i])
	}
}
