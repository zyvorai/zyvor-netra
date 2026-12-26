// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package netdiag

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

func write(t *testing.T, root, path, body string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCollect(t *testing.T) {
	root := t.TempDir()
	write(t, root, "proc/net/snmp", "Ip: ReasmFails FragFails\nIp: 3 4\nTcp: MaxConn OutSegs RetransSegs\nTcp: -1 100 5\n")
	write(t, root, "proc/net/netstat", "TcpExt: TCPToZeroWindowAdv IPReversePathFilter\nTcpExt: 7 8\n")
	write(t, root, "proc/net/stat/nf_conntrack", "entries insert insert_failed\n00000001 00000000 0000000a\n00000001 00000000 00000001\n")
	write(t, root, "proc/net/softnet_stat", "0000000a 0 0 0 0 0 0 0 0 0 0 0 00000000\n00000014 0 0 0 0 0 0 0 0 0 0 0 00000002\n")
	write(t, root, "proc/net/route", "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\neth0\t00000000\t01\t0003\t0\t0\t0\t00000000\n")
	write(t, root, "proc/sys/net/ipv4/conf/all/rp_filter", "0\n")
	write(t, root, "proc/sys/net/ipv4/conf/eth0/rp_filter", "1\n")
	for file, v := range map[string]string{"mtu": "1500", "operstate": "up", "speed": "100", "duplex": "half", "carrier_changes": "2", "statistics/rx_crc_errors": "9", "device/vendor": "x"} {
		write(t, root, "sys/class/net/eth0/"+file, v+"\n")
	}
	write(t, root, "sys/class/net/flannel.1/uevent", "DEVTYPE=vxlan\nINTERFACE=flannel.1\n")
	write(t, root, "sys/class/net/flannel.1/mtu", "1500\n")
	write(t, root, "sys/class/net/veth1/mtu", "1500\n")
	write(t, root, "proc/net/bonding/bond0", "Bonding Mode: IEEE 802.3ad Dynamic link aggregation\nMII Status: up\n\nSlave Interface: eth1\nMII Status: up\nLink Failure Count: 1\nAggregator ID: 1\n\nSlave Interface: eth2\nMII Status: down\nLink Failure Count: 0\nAggregator ID: 2\n")

	s := Collect(root)
	want := map[string]uint64{
		"Ip.ReasmFails": 3, "Ip.FragFails": 4, "Tcp.OutSegs": 100, "Tcp.RetransSegs": 5, "TcpExt.TCPToZeroWindowAdv": 7, "TcpExt.IPReversePathFilter": 8,
		"conntrack.insert_failed": 11, "cpu.0.processed": 10, "cpu.2.processed": 20, "link.eth0.carrier_changes": 2, "link.eth0.rx_crc_errors": 9,
		"bond.bond0.eth1.link_failures": 1,
	}
	for k, v := range want {
		if s.Counters[k] != v {
			t.Errorf("%s = %d, want %d", k, s.Counters[k], v)
		}
	}
	if _, ok := s.Counters["link.eth0.rx_frame_errors"]; ok {
		t.Error("an unreadable counter was reported as a value")
	}
	if len(s.Links) != 2 || s.RPFilter["eth0"] != 1 || !slices.Equal(s.DefaultLinks, []string{"eth0"}) {
		t.Fatalf("links %+v rp %v default %v", s.Links, s.RPFilter, s.DefaultLinks)
	}
	if len(s.Bonds) != 1 || len(s.Bonds[0].Slaves) != 2 || !s.Bonds[0].Slaves[0].Up || s.Bonds[0].Slaves[1].Up {
		t.Fatalf("bonds %+v", s.Bonds)
	}
}

func TestCollectUnknown(t *testing.T) {
	s := Collect(t.TempDir())
	if len(s.Counters) != 0 {
		t.Fatalf("counters from nothing: %v", s.Counters)
	}
	for _, want := range []string{"proc/net/snmp", "conntrack statistics", "softnet_stat", "network interfaces", "IPv4 routes"} {
		if !slices.Contains(s.Unknown, want) {
			t.Errorf("unknown lacks %q: %v", want, s.Unknown)
		}
	}
}

func samples(a, b map[string]uint64) []models.TuningSample {
	prefix := func(m map[string]uint64) map[string]uint64 {
		out := map[string]uint64{}
		for k, v := range m {
			out[SamplePrefix+k] = v
		}
		return out
	}
	at := time.Unix(1000, 0)
	return []models.TuningSample{{At: at, Counters: prefix(a)}, {At: at.Add(100 * time.Second), Counters: prefix(b)}}
}

func ids(n NodeReport) []string {
	var out []string
	for _, f := range n.Findings {
		out = append(out, f.ID)
		if len(f.Evidence) == 0 || f.Hint == "" || f.Commands.Check == "" || f.Commands.Verify == "" {
			out = append(out, "incomplete:"+f.ID)
		}
	}
	slices.Sort(out)
	return out
}

func TestFindings(t *testing.T) {
	snap := models.NetDiagSnapshot{
		Links: []models.NetDiagLink{
			{Name: "eth0", Kind: "physical", MTU: 1500, OperState: "up", SpeedMbps: 100, Duplex: "half"},
			{Name: "flannel.1", Kind: "vxlan", MTU: 1500},
			{Name: "cilium_vxlan", Kind: "vxlan", MTU: 1500},
		},
		DefaultLinks: []string{"eth0"},
		Bonds:        []models.NetDiagBond{{Name: "bond0", Slaves: []models.NetDiagBondSlave{{Name: "a", Up: true, AggregatorID: "1"}, {Name: "b", Up: true, AggregatorID: "2"}, {Name: "c"}}}},
		RPFilter:     map[string]int{"eth0": 1},
		Clock:        &models.NetDiagClock{},
	}
	zero := map[string]uint64{}
	for _, k := range []string{"Ip.ReasmFails", "Ip.FragFails", "Tcp.OutSegs", "Tcp.RetransSegs", "TcpExt.TCPToZeroWindowAdv", "TcpExt.IPReversePathFilter", "conntrack.insert_failed", "link.eth0.carrier_changes", "link.eth0.rx_crc_errors", "bond.bond0.a.link_failures", "cpu.0.processed", "cpu.1.processed", "cpu.2.processed", "cpu.3.processed"} {
		zero[k] = 0
	}
	busy := map[string]uint64{}
	for k := range zero {
		busy[k] = 500
	}
	busy["Tcp.OutSegs"], busy["cpu.0.processed"] = 10_000, 5_000_000
	got := ids(node("n", snap, samples(zero, busy)))
	want := []string{"bond-lacp-split", "bond-link-failures", "bond-member-down", "clock-unsynchronised", "conntrack-insert-failed", "fragmentation-failures", "link-errors", "link-flapping", "link-negotiation", "reassembly-failures", "receive-cpu-imbalance", "reverse-path-drops", "tcp-retransmits", "tcp-zero-window", "tunnel-mtu"}
	if !slices.Equal(got, want) {
		t.Fatalf("findings %v", got)
	}

	// Lifetime totals, a single report and a reset counter justify nothing.
	quiet := models.NetDiagSnapshot{Clock: &models.NetDiagClock{Synced: true}}
	for name, s := range map[string][]models.TuningSample{"flat": samples(busy, busy), "reset": samples(busy, zero), "one": samples(zero, busy)[:1], "new": samples(nil, busy)} {
		if n := node("n", quiet, s); len(n.Findings) != 0 {
			t.Errorf("%s: %v", name, ids(n))
		}
	}
}
