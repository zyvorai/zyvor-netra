// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agent

import (
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/bpfabi"
	"github.com/zyvorai/netra/internal/models"
)

func TestEveryCReasonCodeIsNamedByTheAgent(t *testing.T) {
	d := bpfabi.Defines(t, "../../bpf/netra_tc.c")
	for name, v := range d {
		if strings.HasPrefix(name, "REASON_") && v != 0 && reasonName(byte(v)) == "" {
			t.Errorf("%s=%d has no name in reasonName", name, v)
		}
	}
	for name, want := range map[string]byte{"HOOK_TC": 1, "HOOK_CGROUP": 2, "HOOK_XDP": 3, "HOOK_SOCKET": 4, "HOOK_SOCKOPS": 5} {
		if int(want) != d[name] || hookName(want) == "unknown" {
			t.Errorf("%s drifted: C=%d", name, d[name])
		}
	}
	for name, v := range d {
		if strings.HasPrefix(name, "EVT_") && eventName(byte(v)) == "event" {
			t.Errorf("%s=%d has no name in eventName", name, v)
		}
	}
}

func TestPolicyDropDecodeMatchesTheCLayout(t *testing.T) {
	d := bpfabi.Defines(t, "../../bpf/netra_tc.c")
	if d["DIR_INGRESS"] != 1 || d["DIR_EGRESS"] != 2 {
		t.Fatalf("direction codes changed in C: %v %v", d["DIR_INGRESS"], d["DIR_EGRESS"])
	}
	var k [40]byte
	var v [24]byte
	k[0], k[1], k[2], k[3] = 4, 6, byte(d["DIR_EGRESS"]), byte(d["REASON_PORT"])
	k[4], k[5] = 0xc3, 0x50 // 50000, network order (copied from the TCP header)
	k[6], k[7] = 0x01, 0xbb // 443
	copy(k[8:12], []byte{10, 0, 0, 5})
	copy(k[24:28], []byte{10, 0, 0, 9})
	v[0], v[8], v[16] = 3, 4, 5
	got := decodePolicyDrop(k, v)
	if got.SrcPort != 50000 || got.DstPort != 443 || got.SrcAddr != "10.0.0.5" || got.DstAddr != "10.0.0.9" ||
		got.Reason != 3 || got.Direction != 2 || got.Packets != 3 || got.Bytes != 4 || got.LastNS != 5 {
		t.Fatalf("%+v", got)
	}
}

func TestEgressPolicyDropsAreAttributedUsingTheCDirectionCode(t *testing.T) {
	d := bpfabi.Defines(t, "../../bpf/netra_tc.c")
	a := &Agent{}
	tcp := []models.TCPHealthStat{{Family: "IPv4", LocalIP: "10.0.0.5", LocalPort: 50000, RemoteIP: "10.0.0.9", RemotePort: 443, PID: 7, Comm: "curl"}}
	drops := []models.PolicyDropStat{{Family: 4, Protocol: 6, Direction: uint8(d["DIR_EGRESS"]), SrcAddr: "10.0.0.5", SrcPort: 50000, DstAddr: "10.0.0.9", DstPort: 443}}
	got := a.attributePolicyDrops(drops, tcp)
	if got[0].AttributionState != "attributed" || got[0].PID != 7 {
		t.Fatalf("%+v", got[0])
	}
}
