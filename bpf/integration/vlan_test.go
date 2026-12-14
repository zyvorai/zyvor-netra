// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux && bpfintegration

package bpfintegration

import (
	"encoding/binary"
	"net"
	"testing"
)

// withVLAN inserts one 802.1Q/802.1ad tag (tpid) with the given VLAN id right
// after the MAC addresses of an untagged Ethernet frame, so the original
// EtherType becomes the tag's encapsulated protocol. Call it twice for QinQ
// (outermost tag last).
func withVLAN(frame []byte, tpid, vid uint16) []byte {
	out := make([]byte, 0, len(frame)+4)
	out = append(out, frame[:12]...)
	out = binary.BigEndian.AppendUint16(out, tpid)
	out = binary.BigEndian.AppendUint16(out, vid)
	return append(out, frame[12:]...)
}

// TestVLANTaggedFramesStillMeetAddressDenyRules proves that an 802.1Q / 802.1ad
// tag (or two, QinQ) in front of the IP header does not hide a frame from the
// tc handlers and XDP programs. They used to look only at the outer EtherType,
// so a tagged frame was passed untouched and escaped address deny rules and
// the shield rate limits (XDP always sees the tag in the packet; tc does when
// rx-vlan-offload is off or for the inner tag of QinQ).
func TestVLANTaggedFramesStillMeetAddressDenyRules(t *testing.T) {
	coll := loadCollection(t)
	setEnforceMode(t, coll)
	cidr := mustMap(t, coll, "blocked_cidr_v4")
	const (
		dirIngress = 1
		dirEgress  = 2
		tpid8021Q  = 0x8100
		tpid8021AD = 0x88a8
	)
	denied := net.ParseIP("203.0.113.42")
	other := net.ParseIP("198.51.100.9")
	local := net.ParseIP("10.0.0.5")
	if err := cidr.Put(cidrKey4(24, dirEgress, net.ParseIP("203.0.113.0")), uint8(1)); err != nil {
		t.Fatalf("seed blocked_cidr_v4 egress: %v", err)
	}
	if err := cidr.Put(cidrKey4(24, dirIngress, net.ParseIP("203.0.113.0")), uint8(1)); err != nil {
		t.Fatalf("seed blocked_cidr_v4 ingress: %v", err)
	}

	type frameCase struct {
		name  string
		frame func(peer net.IP) []byte
	}
	egressFrame := func(peer net.IP) []byte { return buildTCFrame(local, peer, 40001, 443, tcpSYN) }
	ingressFrame := func(peer net.IP) []byte { return buildTCFrame(peer, local, 40001, 443, tcpSYN) }
	variants := func(base func(net.IP) []byte) []frameCase {
		return []frameCase{
			{"untagged", base},
			{"dot1q", func(p net.IP) []byte { return withVLAN(base(p), tpid8021Q, 100) }},
			{"dot1ad", func(p net.IP) []byte { return withVLAN(base(p), tpid8021AD, 100) }},
			{"qinq", func(p net.IP) []byte { return withVLAN(withVLAN(base(p), tpid8021Q, 7), tpid8021AD, 100) }},
		}
	}

	t.Run("tc_egress", func(t *testing.T) {
		prog := mustProgram(t, coll, "netra_egress")
		for _, c := range variants(egressFrame) {
			t.Run(c.name+"_denied", func(t *testing.T) {
				ret, _, err := prog.Test(c.frame(denied))
				if err != nil {
					t.Fatalf("Program.Test: %v", err)
				}
				if ret != tcActShot {
					t.Fatalf("verdict %s, want %s", fmtVerdict(ret), fmtVerdict(tcActShot))
				}
			})
			t.Run(c.name+"_unrelated", func(t *testing.T) {
				ret, _, err := prog.Test(c.frame(other))
				if err != nil {
					t.Fatalf("Program.Test: %v", err)
				}
				if ret != tcActOK {
					t.Fatalf("verdict %s, want %s", fmtVerdict(ret), fmtVerdict(tcActOK))
				}
			})
		}
	})

	t.Run("tc_ingress", func(t *testing.T) {
		prog := mustProgram(t, coll, "netra_ingress")
		for _, c := range variants(ingressFrame) {
			ret, _, err := prog.Test(c.frame(denied))
			if err != nil {
				t.Fatalf("%s: Program.Test: %v", c.name, err)
			}
			if ret != tcActShot {
				t.Fatalf("%s: verdict %s, want %s", c.name, fmtVerdict(ret), fmtVerdict(tcActShot))
			}
		}
	})

	t.Run("xdp_ingress", func(t *testing.T) {
		prog := mustProgram(t, coll, "netra_xdp_ingress")
		for _, c := range variants(ingressFrame) {
			ret, _, err := prog.Test(c.frame(denied))
			if err != nil {
				t.Fatalf("%s: Program.Test: %v", c.name, err)
			}
			if ret != xdpDrop {
				t.Fatalf("%s denied: verdict %d, want XDP_DROP", c.name, ret)
			}
			ret, _, err = prog.Test(c.frame(other))
			if err != nil {
				t.Fatalf("%s: Program.Test: %v", c.name, err)
			}
			if ret != xdpPass {
				t.Fatalf("%s unrelated: verdict %d, want XDP_PASS", c.name, ret)
			}
		}
	})

	t.Run("truncated_tag_is_passed", func(t *testing.T) {
		// A tag cut off after its TPID cannot be parsed: fail open, as for
		// any truncated frame, and must not crash the verifier-checked path.
		frame := withVLAN(egressFrame(denied), tpid8021Q, 100)[:16]
		ret, _, err := mustProgram(t, coll, "netra_egress").Test(frame)
		if err != nil {
			t.Fatalf("Program.Test: %v", err)
		}
		if ret != tcActOK {
			t.Fatalf("verdict %s, want %s", fmtVerdict(ret), fmtVerdict(tcActOK))
		}
	})
}

// TestShieldVLANTaggedSynFloodIsLimited proves the XDP shield rate-limits a
// SYN flood whether or not the frames carry VLAN tags.
func TestShieldVLANTaggedSynFloodIsLimited(t *testing.T) {
	coll := loadCollection(t)
	prog := mustProgram(t, coll, "netra_xdp_shield")
	cfg := mustMap(t, coll, "shield_cfg")
	if err := cfg.Put(uint32(0), shieldConfig{Generation: 1, Mode: 2, ProtectAll: 1, SynPPS: 1, UDPPPS: 1000000, ICMPPPS: 1000000, OtherPPS: 1000000, BurstSeconds: 1}); err != nil {
		t.Fatal(err)
	}
	tag := func(name string, wrap func([]byte) []byte, src string) {
		t.Run(name, func(t *testing.T) {
			dropped := 0
			for i := 0; i < 5; i++ {
				ret, _, err := prog.Test(wrap(v6TCPFrame(src, 443, tcpSYN)))
				if err != nil {
					t.Fatalf("Program.Test: %v", err)
				}
				if ret == xdpDrop {
					dropped++
				}
			}
			if dropped == 0 {
				t.Fatal("a tagged SYN flood from one source must hit the SYN budget")
			}
		})
	}
	tag("untagged", func(f []byte) []byte { return f }, "fd98::b1")
	tag("dot1q", func(f []byte) []byte { return withVLAN(f, 0x8100, 100) }, "fd98::b2")
	tag("qinq", func(f []byte) []byte { return withVLAN(withVLAN(f, 0x8100, 7), 0x88a8, 100) }, "fd98::b3")
}
