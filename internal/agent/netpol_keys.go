// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"net"
	"strings"

	"github.com/zyvorai/netra/internal/models"
)

// netpolPeerKey mirrors struct netpol_peer4_key in bpf/netra_tc.c (16 bytes,
// no padding). It is marshalled in the host's native byte order, so every
// field the kernel compares against raw packet bytes must be pre-arranged.
type netpolPeerKey struct {
	CgroupID  uint64
	Peer      uint32
	Port      uint16
	Protocol  uint8
	Direction uint8
}

// netpolWirePort returns the uint16 whose native-endian bytes equal the port's
// big-endian wire bytes. The datapath copies the port straight out of the
// packet (tcp->dest) and compares the raw bytes, so a host-order port number
// never matches a real, non-palindromic port on a little-endian host.
func netpolWirePort(port uint16) uint16 {
	return native.Uint16([]byte{byte(port >> 8), byte(port)})
}

// netpolDirs resolves a rule direction to datapath DIR_* values. Empty or
// unknown means both, matching the controller's default.
func netpolDirs(direction string) []uint8 {
	switch strings.ToLower(direction) {
	case "ingress":
		return []uint8{1}
	case "egress":
		return []uint8{2}
	}
	return []uint8{1, 2}
}

// netpolDenyKeys expands one legacy netpol_deny4 rule into the map keys the
// datapath will look up.
func netpolDenyKeys(d models.NetPolPeerDeny) []netpolPeerKey {
	ip := net.ParseIP(d.PeerIPv4)
	if ip == nil || ip.To4() == nil {
		return nil
	}
	proto := uint8(0)
	switch strings.ToUpper(d.Protocol) {
	case "TCP":
		proto = 6
	case "UDP":
		proto = 17
	}
	var keys []netpolPeerKey
	for _, dir := range netpolDirs(d.Direction) {
		keys = append(keys, netpolPeerKey{CgroupID: d.CgroupID, Peer: native.Uint32(ip.To4()), Port: netpolWirePort(d.Port), Protocol: proto, Direction: dir})
	}
	return keys
}
