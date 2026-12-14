// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux && bpfintegration

package bpfintegration

import (
	"encoding/binary"
	"net"
	"testing"
)

// TestFragmentedIPv4StillMeetsAddressDenyRules proves that an address deny is
// applied to IPv4 fragments. A non-first fragment has no L4 header, and a
// truncated first fragment has only part of one; the handler used to return
// "allow" as soon as the TCP/UDP header was not fully in the linear area, which
// skipped every deny rule, so a denied destination was reachable by sending
// fragments. The verdict for an address rule must not depend on whether the
// L4 header is present.
func TestFragmentedIPv4StillMeetsAddressDenyRules(t *testing.T) {
	coll := loadCollection(t)
	setEnforceMode(t, coll)
	prog := mustProgram(t, coll, "netra_egress")

	const dirEgress = 2
	blocked := net.ParseIP("203.0.113.42")
	other := net.ParseIP("198.51.100.9")
	src := net.ParseIP("10.0.0.5")
	if err := mustMap(t, coll, "blocked_cidr_v4").Put(cidrKey4(24, dirEgress, net.ParseIP("203.0.113.0")), uint8(1)); err != nil {
		t.Fatalf("seed blocked_cidr_v4: %v", err)
	}

	// fragment returns an Ethernet+IPv4 frame whose IPv4 frag_off field is fragOff
	// (host order, flags in the top 3 bits) and whose L4 area is l4len zero bytes.
	fragment := func(dst net.IP, fragOff uint16, l4len int) []byte {
		buf := make([]byte, ethHdrLen+ipHdrLen+l4len)
		binary.BigEndian.PutUint16(buf[12:14], 0x0800)
		ip := buf[ethHdrLen : ethHdrLen+ipHdrLen]
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(ipHdrLen+l4len))
		binary.BigEndian.PutUint16(ip[6:8], fragOff)
		ip[8], ip[9] = 64, 6 // ttl, TCP
		copy(ip[12:16], src.To4())
		copy(ip[16:20], dst.To4())
		return buf
	}
	const (
		moreFragments = 0x2000
		offset185     = 185 // in 8-byte units: a non-first fragment
	)

	cases := []struct {
		name  string
		frame []byte
		want  uint32
	}{
		{"whole_packet_control", buildTCFrame(src, blocked, 40001, 443, tcpSYN), tcActShot},
		{"non_first_fragment", fragment(blocked, offset185, tcpHdrLen), tcActShot},
		{"truncated_first_fragment", fragment(blocked, moreFragments, 8), tcActShot},
		{"non_first_fragment_to_unrelated_destination", fragment(other, offset185, tcpHdrLen), tcActOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ret, _, err := prog.Test(c.frame)
			if err != nil {
				t.Fatalf("Program.Test: %v", err)
			}
			if ret != c.want {
				t.Fatalf("verdict %s, want %s", fmtVerdict(ret), fmtVerdict(c.want))
			}
		})
	}
}
