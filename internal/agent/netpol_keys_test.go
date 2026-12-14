// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

// marshal encodes k the way cilium/ebpf does for a map key: binary.Write in
// native byte order (little-endian on every host Netra ships a bpfel object for).
func marshalNetpolKey(t *testing.T, k netpolPeerKey) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := binary.Write(&b, binary.LittleEndian, k); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestNetpolPeerKeyIsSixteenBytes(t *testing.T) {
	if n := binary.Size(netpolPeerKey{}); n != 16 {
		t.Fatalf("netpol_peer4_key is 16 bytes in bpf/netra_tc.c, Go key is %d", n)
	}
}

// netpol_denies4 looks the key up with .port = tcp->dest, i.e. the two wire
// bytes (big-endian) copied verbatim. The legacy deny writer stored the host
// order number, so a deny for port 443 was keyed 0xBB 0x01 and never matched
// the packet's 0x01 0xBB.
func TestNetpolDenyKeyPortIsInWireOrder(t *testing.T) {
	keys := netpolDenyKeys(models.NetPolPeerDeny{CgroupID: 7, PeerIPv4: "10.1.2.3", Port: 443, Protocol: "TCP", Direction: "egress"})
	if len(keys) != 1 {
		t.Fatalf("keys = %d, want 1", len(keys))
	}
	got := marshalNetpolKey(t, keys[0])
	want := []byte{
		7, 0, 0, 0, 0, 0, 0, 0, // cgroup_id, native
		10, 1, 2, 3, // peer: address bytes as on the wire
		0x01, 0xbb, // port 443 as on the wire
		6, // TCP
		2, // DIR_EGRESS
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("key bytes = % x\nwant        % x", got, want)
	}
}

func TestNetpolWirePortMatchesPacketBytes(t *testing.T) {
	for _, p := range []uint16{22, 80, 443, 8080, 53, 65535} {
		wire := []byte{byte(p >> 8), byte(p)}
		// What the datapath holds after loading tcp->dest on a little-endian host.
		if got := binary.LittleEndian.Uint16(wire); netpolWirePort(p) != got {
			t.Errorf("port %d: key %#04x, packet %#04x", p, netpolWirePort(p), got)
		}
	}
}
