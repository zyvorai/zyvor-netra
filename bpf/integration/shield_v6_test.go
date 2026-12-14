// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux && bpfintegration

package bpfintegration

import (
	"encoding/binary"
	"net"
	"testing"
)

const (
	xdpDrop = 1
	xdpPass = 2
)

type shieldConfig struct {
	Generation, Mode, ProtectAll, SynPPS, UDPPPS, ICMPPPS, OtherPPS, BurstSeconds uint32
}

func v6TCPFrame(src string, dport uint16, flags byte) []byte {
	l4 := l4tcp(40000, dport, flags)
	ip := make([]byte, 40)
	ip[0] = 6 << 4
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(l4)))
	ip[6], ip[7] = 6, 64
	copy(ip[8:24], net.ParseIP(src).To16())
	copy(ip[24:40], net.ParseIP("fd98::1").To16())
	return pad64(append(append(eth(0x86DD), ip...), l4...))
}

// TestShieldV6OnlyBareSynIsSynClass proves the IPv6 shield rate-limits TCP
// the way IPv4 does: only a bare SYN counts against the SYN budget. Before
// the fix every IPv6 TCP segment was classed as a SYN, so the ACK and data
// packets of an established connection were dropped once the (small) SYN
// budget was spent, while the generous "other" budget was never consulted.
func TestShieldV6OnlyBareSynIsSynClass(t *testing.T) {
	coll := loadCollection(t)
	prog := mustProgram(t, coll, "netra_xdp_shield")
	cfg := mustMap(t, coll, "shield_cfg")
	// Enforce, protect everything, one SYN per second with a one second
	// burst (a second SYN from the same source is over budget), a very
	// large budget for everything else.
	if err := cfg.Put(uint32(0), shieldConfig{Generation: 1, Mode: 2, ProtectAll: 1, SynPPS: 1, UDPPPS: 1000000, ICMPPPS: 1000000, OtherPPS: 1000000, BurstSeconds: 1}); err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, src string, flags byte, n int) (dropped int) {
		t.Helper()
		for i := 0; i < n; i++ {
			ret, _, err := prog.Test(v6TCPFrame(src, 443, flags))
			if err != nil {
				t.Fatalf("Program.Test: %v", err)
			}
			if ret == xdpDrop {
				dropped++
			} else if ret != xdpPass {
				t.Fatalf("unexpected verdict %d", ret)
			}
		}
		return dropped
	}

	t.Run("syn_flood_is_limited", func(t *testing.T) {
		if d := run(t, "fd98::a1", tcpSYN, 5); d == 0 {
			t.Fatal("a SYN flood from one source must hit the SYN budget")
		}
	})
	t.Run("established_traffic_is_not_syn_limited", func(t *testing.T) {
		if d := run(t, "fd98::a2", tcpACK, 5); d != 0 {
			t.Fatalf("ACK segments dropped %d of 5: they are not SYNs and must use the other budget", d)
		}
	})
	t.Run("syn_ack_is_not_a_bare_syn", func(t *testing.T) {
		if d := run(t, "fd98::a3", tcpSYN|tcpACK, 5); d != 0 {
			t.Fatalf("SYN+ACK dropped %d of 5, want 0", d)
		}
	})
}
