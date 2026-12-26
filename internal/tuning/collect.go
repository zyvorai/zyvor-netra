// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package tuning is a read-only kernel tuning advisor: it collects current
// sysctl/limit values and the counters that justify changing them, and turns
// deltas over a window into suggestions. It never writes anything.
package tuning

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/zyvorai/netra/internal/models"
)

// Sysctls is the allow-list the collector reads.
var Sysctls = []string{
	"net.core.netdev_max_backlog", "net.core.netdev_budget", "net.core.netdev_budget_usecs",
	"net.core.rmem_max", "net.core.rmem_default", "net.core.wmem_max", "net.core.somaxconn",
	"net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem", "net.ipv4.tcp_mem", "net.ipv4.udp_mem",
	"net.ipv4.tcp_max_syn_backlog", "net.ipv4.tcp_syncookies", "net.ipv4.tcp_max_tw_buckets",
	"net.ipv4.ip_local_port_range",
	"net.netfilter.nf_conntrack_max", "net.netfilter.nf_conntrack_buckets",
	"net.netfilter.nf_conntrack_tcp_timeout_established",
	"net.ipv4.neigh.default.gc_thresh1", "net.ipv4.neigh.default.gc_thresh2", "net.ipv4.neigh.default.gc_thresh3",
	"net.ipv6.neigh.default.gc_thresh1", "net.ipv6.neigh.default.gc_thresh2", "net.ipv6.neigh.default.gc_thresh3",
	"fs.file-max", "fs.nr_open",
}

var netCounters = map[string][]string{
	"Ip":     {"InDiscards", "OutDiscards"},
	"IpExt":  {"InNoRoutes"},
	"Udp":    {"RcvbufErrors", "SndbufErrors", "MemErrors"},
	"Udp6":   {"RcvbufErrors", "SndbufErrors"},
	"TcpExt": {"ListenOverflows", "ListenDrops", "TCPReqQFullDrop", "TCPReqQFullDoCookies", "TCPBacklogDrop", "TCPRcvQDrop", "PruneCalled", "RcvPruned", "OfoPruned", "TCPRcvCollapsed", "TCPMemoryPressures", "TCPAbortOnMemory", "TCPTimeWaitOverflow"},
}

const (
	maxPIDs      = 8192
	topProcesses = 5
)

// Collect reads root ("/" in production, a fixture directory in tests).
// Every source is best-effort; a missing one is listed in Unknown.
func Collect(root string) models.TuningSnapshot {
	s := CollectCounters(root)
	ApplyScan(&s, ScanSockets(root, s.Sysctls["net.ipv4.ip_local_port_range"]))
	return s
}

// SocketScan is the expensive part of a collection: walking every socket and
// every process. The agent reuses one for a while.
type SocketScan struct {
	Busiest      uint64
	BusiestOK    bool
	Processes    []models.TuningProcessFD
	ProcessScope string
	NetNS        string
	Unknown      []string
}

// ScanSockets reads the socket tables and /proc/<pid>/fd.
func ScanSockets(root, portRange string) SocketScan {
	if root == "" {
		root = "/"
	}
	p := func(parts ...string) string { return filepath.Join(append([]string{root}, parts...)...) }
	s := SocketScan{ProcessScope: "agent-only", NetNS: "unknown"}
	s.Busiest, s.BusiestOK = busiestDestination(p, portRange)
	if !s.BusiestOK {
		s.Unknown = append(s.Unknown, "ephemeral port usage")
	}
	readProcesses(p, &s)
	return s
}

// ApplyScan merges a socket scan into a counter snapshot.
func ApplyScan(s *models.TuningSnapshot, scan SocketScan) {
	if scan.BusiestOK {
		s.Values["ports.busiest_destination"] = scan.Busiest
	}
	s.Processes, s.ProcessScope, s.NetNS = scan.Processes, scan.ProcessScope, scan.NetNS
	s.Unknown = append(s.Unknown, scan.Unknown...)
	sort.Strings(s.Unknown)
}

// CollectCounters reads sysctls, counters and table levels.
func CollectCounters(root string) models.TuningSnapshot {
	if root == "" {
		root = "/"
	}
	s := models.TuningSnapshot{Sysctls: map[string]string{}, Counters: map[string]uint64{}, Values: map[string]uint64{}, NetNS: "unknown", ProcessScope: "agent-only"}
	p := func(parts ...string) string { return filepath.Join(append([]string{root}, parts...)...) }
	unknown := func(name string) { s.Unknown = append(s.Unknown, name) }

	for _, name := range Sysctls {
		b, err := os.ReadFile(p("proc", "sys", strings.ReplaceAll(name, ".", "/")))
		if err != nil {
			unknown(name)
			continue
		}
		s.Sysctls[name] = strings.Join(strings.Fields(string(b)), " ")
	}
	if !readSoftnet(p("proc/net/softnet_stat"), s.Counters) {
		unknown("softnet_stat")
	}
	for _, f := range []string{"proc/net/snmp", "proc/net/netstat"} {
		if !readPairs(p(f), s.Counters) {
			unknown(f)
		}
	}
	readSNMP6(p("proc/net/snmp6"), s.Counters)
	if !readStatTable(p("proc/net/stat/nf_conntrack"), "nf", []string{"insert_failed", "drop", "early_drop"}, s.Counters, nil, "") {
		unknown("conntrack statistics")
	}
	if !readStatTable(p("proc/net/stat/arp_cache"), "arp", []string{"table_fulls"}, s.Counters, s.Values, "arp.entries") {
		unknown("arp_cache statistics")
	}
	readStatTable(p("proc/net/stat/ndisc_cache"), "ndisc", []string{"table_fulls"}, s.Counters, s.Values, "ndisc.entries")

	if v, ok := readUint(p("proc/sys/net/netfilter/nf_conntrack_count")); ok {
		s.Values["conntrack.count"] = v
	} else {
		unknown("nf_conntrack_count")
	}
	if f := fields(p("proc/sys/fs/file-nr")); len(f) == 3 {
		if v, err := strconv.ParseUint(f[0], 10, 64); err == nil {
			s.Values["file.allocated"] = v
		}
	} else {
		unknown("file-nr")
	}
	for line := range strings.SplitSeq(readString(p("proc/meminfo")), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
			if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				s.Values["mem.total_bytes"] = v * 1024
			}
		}
	}
	s.Values["mem.page_size"] = uint64(os.Getpagesize())
	if !readSockstat(p("proc/net/sockstat"), s.Values) {
		unknown("sockstat")
	}
	readNICs(p("sys/class/net"), s.Counters)
	sort.Strings(s.Unknown)
	return s
}

func fields(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return strings.Fields(string(b))
}

func readString(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func readUint(path string) (uint64, bool) {
	f := fields(path)
	if len(f) != 1 {
		return 0, false
	}
	v, err := strconv.ParseUint(f[0], 10, 64)
	return v, err == nil
}

// readSoftnet sums dropped and time_squeeze (hex columns 2 and 3) over CPUs.
func readSoftnet(path string, out map[string]uint64) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var dropped, squeeze uint64
	rows := 0
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		d, err1 := strconv.ParseUint(f[1], 16, 64)
		q, err2 := strconv.ParseUint(f[2], 16, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		dropped, squeeze, rows = dropped+d, squeeze+q, rows+1
	}
	if rows == 0 {
		return false
	}
	out["softnet.dropped"], out["softnet.time_squeeze"] = dropped, squeeze
	return true
}

// readPairs parses the header/value line pairs of /proc/net/{snmp,netstat}.
func readPairs(path string, out map[string]uint64) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	lines := strings.Split(string(b), "\n")
	for i := 0; i+1 < len(lines); i++ {
		head, val := strings.Fields(lines[i]), strings.Fields(lines[i+1])
		if len(head) < 2 || len(head) != len(val) || head[0] != val[0] {
			continue
		}
		group := strings.TrimSuffix(head[0], ":")
		for n := 1; n < len(head); n++ {
			for _, want := range netCounters[group] {
				if head[n] == want {
					if v, err := strconv.ParseUint(val[n], 10, 64); err == nil {
						out[group+"."+want] = v
					}
				}
			}
		}
		i++
	}
	return true
}

// readSNMP6 adds IPv6 UDP buffer errors ("Udp6RcvbufErrors 0" lines).
func readSNMP6(path string, out map[string]uint64) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || !strings.HasPrefix(f[0], "Udp6") {
			continue
		}
		name := strings.TrimPrefix(f[0], "Udp6")
		if name == "RcvbufErrors" || name == "SndbufErrors" {
			if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				out["Udp6."+name] = v
			}
		}
	}
}

// readStatTable parses a /proc/net/stat file: a header line then one hex row
// per CPU. Counter columns are summed; the "entries" column is global and
// repeated on every row, so the first row's value is used.
func readStatTable(path, prefix string, columns []string, counters, values map[string]uint64, entriesKey string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return false
	}
	head := strings.Fields(sc.Text())
	sums := map[string]uint64{}
	rows := 0
	for sc.Scan() {
		row := strings.Fields(sc.Text())
		if len(row) != len(head) {
			continue
		}
		for i, name := range head {
			v, err := strconv.ParseUint(row[i], 16, 64)
			if err != nil {
				continue
			}
			if name == "entries" && rows == 0 && values != nil {
				values[entriesKey] = v
			}
			for _, c := range columns {
				if name == c {
					sums[c] += v
				}
			}
		}
		rows++
	}
	if rows == 0 {
		return false
	}
	for c, v := range sums {
		counters[prefix+"."+c] = v
	}
	return true
}

// readSockstat takes TCP memory (pages) and TIME_WAIT, and UDP memory.
func readSockstat(path string, out map[string]uint64) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		for i := 1; i+1 < len(f); i += 2 {
			v, err := strconv.ParseUint(f[i+1], 10, 64)
			if err != nil {
				continue
			}
			switch f[0] + f[i] {
			case "TCP:mem":
				out["tcp.mem_pages"] = v
			case "TCP:tw":
				out["tcp.time_wait"] = v
			case "UDP:mem":
				out["udp.mem_pages"] = v
			}
		}
	}
	return true
}

// readNICs reads loss counters of interfaces backed by a device (physical or
// virtio NICs). veth, bridge and tunnel drops are not ring or driver loss.
func readNICs(dir string, out map[string]uint64) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		base := filepath.Join(dir, e.Name())
		if _, err := os.Stat(filepath.Join(base, "device")); err != nil {
			continue
		}
		for key, file := range map[string]string{"rx_missed": "rx_missed_errors", "rx_fifo": "rx_fifo_errors", "rx_dropped": "rx_dropped", "tx_dropped": "tx_dropped"} {
			if v, ok := readUint(filepath.Join(base, "statistics", file)); ok {
				out["nic."+e.Name()+"."+key] = v
			}
		}
	}
}

// busiestDestination counts TCP sockets in the ephemeral range per
// (local address, remote address:port) and returns the largest group.
// No address leaves this function.
func busiestDestination(p func(...string) string, portRange string) (uint64, bool) {
	lo, hi, ok := parseRange(portRange)
	if !ok {
		return 0, false
	}
	groups := map[string]uint64{}
	read := false
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(p("proc/net", name))
		if err != nil {
			continue
		}
		read = true
		sc := bufio.NewScanner(f)
		sc.Scan()
		for n := 0; sc.Scan() && n < 500_000; n++ {
			c := strings.Fields(sc.Text())
			if len(c) < 4 || c[3] == "0A" {
				continue
			}
			addr, port, found := strings.Cut(c[1], ":")
			v, err := strconv.ParseUint(port, 16, 16)
			if !found || err != nil || v < lo || v > hi {
				continue
			}
			key := addr + ">" + c[2]
			if _, seen := groups[key]; seen || len(groups) < 65536 {
				groups[key]++
			}
		}
		_ = f.Close()
	}
	var max uint64
	for _, v := range groups {
		if v > max {
			max = v
		}
	}
	return max, read
}

func parseRange(v string) (lo, hi uint64, ok bool) {
	f := strings.Fields(v)
	if len(f) != 2 {
		return 0, 0, false
	}
	lo, err1 := strconv.ParseUint(f[0], 10, 16)
	hi, err2 := strconv.ParseUint(f[1], 10, 16)
	return lo, hi, err1 == nil && err2 == nil && lo <= hi
}

// readProcesses finds the processes closest to their own open-file limit and
// works out which PID and network namespaces the snapshot describes.
func readProcesses(p func(...string) string, s *SocketScan) {
	// PID 2 is kthreadd only in the host's PID namespace.
	if b, err := os.ReadFile(p("proc/2/comm")); err == nil && strings.TrimSpace(string(b)) == "kthreadd" {
		s.ProcessScope = "host"
		host, err1 := os.Readlink(p("proc/1/ns/net"))
		self, err2 := os.Readlink(p("proc/self/ns/net"))
		if err1 == nil && err2 == nil {
			s.NetNS = "container"
			if host == self {
				s.NetNS = "host"
			}
		}
	}
	entries, err := os.ReadDir(p("proc"))
	if err != nil {
		s.Unknown = append(s.Unknown, "process file descriptors")
		return
	}
	var all []models.TuningProcessFD
	scanned, denied := 0, 0
	for _, e := range entries {
		pid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil || scanned >= maxPIDs {
			continue
		}
		fds, err := os.ReadDir(p("proc", e.Name(), "fd"))
		if err != nil {
			if os.IsPermission(err) {
				denied++
			}
			continue
		}
		scanned++
		limit, ok := openFilesLimit(p("proc", e.Name(), "limits"))
		if !ok {
			continue
		}
		comm, _ := os.ReadFile(p("proc", e.Name(), "comm"))
		all = append(all, models.TuningProcessFD{PID: uint32(pid), Comm: strings.TrimSpace(string(comm)), Open: uint64(len(fds)), Limit: limit})
	}
	if denied > 0 {
		s.Unknown = append(s.Unknown, "file descriptors of "+strconv.Itoa(denied)+" processes (permission denied)")
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i].Open*all[j].Limit, all[j].Open*all[i].Limit
		if a != b {
			return a > b
		}
		return all[i].PID < all[j].PID
	})
	if len(all) > topProcesses {
		all = all[:topProcesses]
	}
	s.Processes = all
}

func openFilesLimit(path string) (uint64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "Max open files"); ok {
			f := strings.Fields(rest)
			if len(f) < 1 {
				break
			}
			v, err := strconv.ParseUint(f[0], 10, 64)
			return v, err == nil && v > 0
		}
	}
	return 0, false
}
