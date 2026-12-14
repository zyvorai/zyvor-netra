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

// netpolProtocols resolves a rule protocol to the IP protocol numbers to key.
// The datapath looks a rule up by the packet's real protocol number and has no
// wildcard step for protocol, so a protocol of ANY (the API default for an
// empty value) must be written once per protocol the datapath evaluates
// (TCP and UDP). A single key with protocol 0 would never match a packet.
func netpolProtocols(protocol string) []uint8 {
	switch strings.ToUpper(strings.TrimSpace(protocol)) {
	case "TCP":
		return []uint8{6}
	case "UDP":
		return []uint8{17}
	}
	return []uint8{6, 17}
}

// netpolDenyKeys expands one legacy netpol_deny4 rule into the map keys the
// datapath will look up.
func netpolDenyKeys(d models.NetPolPeerDeny) []netpolPeerKey {
	ip := net.ParseIP(d.PeerIPv4)
	if ip == nil || ip.To4() == nil {
		return nil
	}
	var keys []netpolPeerKey
	for _, proto := range netpolProtocols(d.Protocol) {
		for _, dir := range netpolDirs(d.Direction) {
			keys = append(keys, netpolPeerKey{CgroupID: d.CgroupID, Peer: native.Uint32(ip.To4()), Port: netpolWirePort(d.Port), Protocol: proto, Direction: dir})
		}
	}
	return keys
}

// netpolRuleKeys expands one v2 rule, for one resolved cgroup, into the map
// keys the datapath will look up. ok is false when the rule names a peer that
// is not an IPv4 address; an empty peer is a port-only rule (peer 0 wildcard).
func netpolRuleKeys(r models.NetPolRule, cgroupID uint64) (keys []netpolPeerKey, ok bool) {
	var peer uint32
	if r.PeerIPv4 != "" {
		ip := net.ParseIP(r.PeerIPv4)
		if ip == nil || ip.To4() == nil {
			return nil, false
		}
		peer = native.Uint32(ip.To4())
	}
	for _, proto := range netpolProtocols(r.Protocol) {
		for _, dir := range netpolDirs(r.Direction) {
			keys = append(keys, netpolPeerKey{CgroupID: cgroupID, Peer: peer, Port: netpolWirePort(r.Port), Protocol: proto, Direction: dir})
		}
	}
	return keys, true
}
