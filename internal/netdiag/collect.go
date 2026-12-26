// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package netdiag diagnoses a node's network from /proc and /sys: link health,
// bonding, MTU, TCP quality, reverse-path filtering, conntrack insert failures,
// receive CPU spread and clock sync. It only reads; the commands in a finding
// are text for the operator (docs/network-diagnostics.md).
package netdiag

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/zyvorai/netra/internal/models"
)

const maxLinks = 64

var protocolCounters = map[string][]string{
	"Ip":     {"ReasmFails", "FragFails"},
	"Tcp":    {"OutSegs", "RetransSegs"},
	"TcpExt": {"TCPToZeroWindowAdv", "IPReversePathFilter"},
}

var linkCounters = []string{"carrier_changes", "rx_crc_errors", "rx_frame_errors", "tx_carrier_errors"}

// Collect reads root ("/" in production, a fixture directory in tests). The
// clock state needs a system call and is filled in by the agent.
func Collect(root string) models.NetDiagSnapshot {
	if root == "" {
		root = "/"
	}
	s := models.NetDiagSnapshot{Counters: map[string]uint64{}, RPFilter: map[string]int{}}
	p := func(parts ...string) string { return filepath.Join(append([]string{root}, parts...)...) }
	unknown := func(name string) { s.Unknown = append(s.Unknown, name) }

	for _, f := range []string{"proc/net/snmp", "proc/net/netstat"} {
		if !readProtocols(p(f), s.Counters) {
			unknown(f)
		}
	}
	if !readInsertFailed(p("proc/net/stat/nf_conntrack"), s.Counters) {
		unknown("conntrack statistics")
	}
	if !readPerCPU(p("proc/net/softnet_stat"), s.Counters) {
		unknown("softnet_stat")
	}
	readLinks(p, &s)
	readBonds(p("proc/net/bonding"), &s)
	links, ok := defaultLinks(p("proc/net/route"))
	if !ok {
		unknown("IPv4 routes")
	}
	s.DefaultLinks = links
	sort.Strings(s.Unknown)
	return s
}

func readString(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

func readInt(path string) (int, bool) {
	v, ok := readString(path)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	return n, err == nil
}

// readProtocols parses the paired header/value lines of snmp and netstat.
func readProtocols(path string, out map[string]uint64) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	lines := strings.Split(string(b), "\n")
	for i := 0; i+1 < len(lines); i += 2 {
		head, values := strings.Fields(lines[i]), strings.Fields(lines[i+1])
		if len(head) < 2 || len(head) != len(values) || head[0] != values[0] {
			continue
		}
		group := strings.TrimSuffix(head[0], ":")
		for n := 1; n < len(head); n++ {
			for _, want := range protocolCounters[group] {
				if head[n] != want {
					continue
				}
				if v, err := strconv.ParseUint(values[n], 10, 64); err == nil {
					out[group+"."+want] = v
				}
			}
		}
	}
	return true
}

// readInsertFailed sums the insert_failed column (hex, one row per CPU).
func readInsertFailed(path string, out map[string]uint64) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	lines := strings.Split(string(b), "\n")
	col := -1
	for i, name := range strings.Fields(lines[0]) {
		if name == "insert_failed" {
			col = i
		}
	}
	if col < 0 {
		return false
	}
	var sum uint64
	rows := 0
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) <= col {
			continue
		}
		v, err := strconv.ParseUint(f[col], 16, 64)
		if err != nil {
			return false
		}
		sum, rows = sum+v, rows+1
	}
	if rows == 0 {
		return false
	}
	out["conntrack.insert_failed"] = sum
	return true
}

// readPerCPU takes each CPU's processed count. Column 13 is the CPU number on
// kernels that print it (offline CPUs are skipped); older ones use row order.
func readPerCPU(path string, out map[string]uint64) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	row := 0
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		v, err := strconv.ParseUint(f[0], 16, 64)
		if err != nil {
			continue
		}
		cpu := uint64(row)
		if len(f) >= 13 {
			if n, err := strconv.ParseUint(f[12], 16, 32); err == nil {
				cpu = n
			}
		}
		out["cpu."+strconv.FormatUint(cpu, 10)+".processed"] = v
		row++
	}
	return row > 0
}

// readLinks takes device-backed and tunnel interfaces. veths and bridges are
// left out: they come and go with pods and carry no link state of their own.
func readLinks(p func(...string) string, s *models.NetDiagSnapshot) {
	entries, err := os.ReadDir(p("sys/class/net"))
	if err != nil {
		s.Unknown = append(s.Unknown, "network interfaces")
		return
	}
	all, allOK := readInt(p("proc/sys/net/ipv4/conf/all/rp_filter"))
	if !allOK {
		s.Unknown = append(s.Unknown, "rp_filter")
	}
	for _, e := range entries {
		name := e.Name()
		at := func(file ...string) string { return p(append([]string{"sys/class/net", name}, file...)...) }
		kind := ""
		if _, err := os.Stat(at("device")); err == nil {
			kind = "physical"
		} else if ue, ok := readString(at("uevent")); ok {
			for line := range strings.SplitSeq(ue, "\n") {
				switch line {
				case "DEVTYPE=vxlan", "DEVTYPE=geneve", "DEVTYPE=wireguard":
					kind = strings.TrimPrefix(line, "DEVTYPE=")
				}
			}
		}
		if kind == "" {
			continue
		}
		if len(s.Links) >= maxLinks {
			s.Unknown = append(s.Unknown, "interfaces beyond the first "+strconv.Itoa(maxLinks))
			break
		}
		l := models.NetDiagLink{Name: name, Kind: kind}
		l.MTU, _ = readInt(at("mtu"))
		l.OperState, _ = readString(at("operstate"))
		// speed is -1 (or unreadable) when the driver does not know it.
		if v, ok := readInt(at("speed")); ok && v > 0 && v < 1<<30 {
			l.SpeedMbps = v
		}
		if v, ok := readString(at("duplex")); ok && v != "unknown" {
			l.Duplex = v
		}
		s.Links = append(s.Links, l)
		if kind == "physical" {
			for _, c := range linkCounters {
				file := at("statistics", c)
				if c == "carrier_changes" {
					file = at(c)
				}
				if v, ok := readString(file); ok {
					if n, err := strconv.ParseUint(v, 10, 64); err == nil {
						s.Counters["link."+name+"."+c] = n
					}
				}
			}
		}
		if own, ok := readInt(p("proc/sys/net/ipv4/conf", name, "rp_filter")); ok && allOK {
			s.RPFilter[name] = max(all, own)
		}
	}
}

// readBonds parses /proc/net/bonding/*. No directory means no bonding.
func readBonds(dir string, s *models.NetDiagSnapshot) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			s.Unknown = append(s.Unknown, "bonding state")
		}
		return
	}
	for _, e := range entries {
		b, ok := readString(filepath.Join(dir, e.Name()))
		if !ok {
			s.Unknown = append(s.Unknown, "bond "+e.Name())
			continue
		}
		bond := models.NetDiagBond{Name: e.Name()}
		var slave *models.NetDiagBondSlave
		for line := range strings.SplitSeq(b, "\n") {
			key, value, found := strings.Cut(strings.TrimSpace(line), ":")
			if !found {
				continue
			}
			value = strings.TrimSpace(value)
			switch key {
			case "Bonding Mode":
				bond.Mode = value
			case "Slave Interface":
				bond.Slaves = append(bond.Slaves, models.NetDiagBondSlave{Name: value})
				slave = &bond.Slaves[len(bond.Slaves)-1]
			case "MII Status":
				if slave != nil {
					slave.Up = value == "up"
				}
			case "Aggregator ID":
				if slave != nil {
					slave.AggregatorID = value
				}
			case "Link Failure Count":
				if n, err := strconv.ParseUint(value, 10, 64); err == nil && slave != nil {
					s.Counters["bond."+bond.Name+"."+slave.Name+".link_failures"] = n
				}
			}
		}
		s.Bonds = append(s.Bonds, bond)
	}
}

// defaultLinks reads the interfaces of the IPv4 default route (main table).
func defaultLinks(path string) ([]string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var out []string
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" {
			out = append(out, f[0])
		}
	}
	return out, true
}
