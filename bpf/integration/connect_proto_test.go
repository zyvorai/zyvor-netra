// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux && bpfintegration

package bpfintegration

import (
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// The cgroup connect hooks run for UDP sockets too. A connected UDP socket must
// not be counted as a TCP connect attempt: resolvers make one per lookup, which
// read as a flood of connections that never established.
// The hooks only observe here (no policy is loaded), so attaching to the root
// cgroup changes nothing for other processes.
func TestConnectHooksRecordTheSocketProtocol(t *testing.T) {
	path := os.Getenv("NETRA_BPF_TEST_OBJECT")
	if path == "" {
		t.Skip("NETRA_BPF_TEST_OBJECT is not set")
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		t.Fatal(err)
	}
	for name := range spec.Programs {
		if name != "netra_connect4" && name != "netra_connect6" {
			delete(spec.Programs, name)
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	defer coll.Close()
	for name, at := range map[string]ebpf.AttachType{"netra_connect4": ebpf.AttachCGroupInet4Connect, "netra_connect6": ebpf.AttachCGroupInet6Connect} {
		l, err := link.AttachCgroup(link.CgroupOptions{Path: "/sys/fs/cgroup", Attach: at, Program: coll.Programs[name]})
		if err != nil {
			t.Fatalf("attach %s: %v", name, err)
		}
		defer l.Close()
	}

	for _, c := range []struct {
		network, address string
		want             uint8
	}{
		{"tcp4", "127.0.0.1:0", 6}, {"udp4", "127.0.0.1:0", 17},
		{"tcp6", "[::1]:0", 6}, {"udp6", "[::1]:0", 17},
	} {
		var port int
		if c.want == 6 {
			l, err := net.Listen(c.network, c.address)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			port = l.Addr().(*net.TCPAddr).Port
		} else {
			l, err := net.ListenPacket(c.network, c.address)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			port = l.LocalAddr().(*net.UDPAddr).Port
		}
		host, _, _ := net.SplitHostPort(c.address)
		conn, err := net.Dial(c.network, net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()

		// struct connect_attempt_key: cgroup id, family, protocol, port (network order), address.
		var k [28]byte
		var v [24]byte
		var got []uint8
		it := coll.Maps["connect_attempts"].Iterate()
		for it.Next(&k, &v) {
			if int(binary.BigEndian.Uint16(k[10:12])) == port && (k[8] == 4) == (c.network[3] == '4') {
				got = append(got, k[9])
			}
		}
		if err := it.Err(); err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: recorded protocols %v, want [%d]", c.network, got, c.want)
		}
	}
}
