// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package models

// NetDiagSnapshot is the node network diagnostics an agent reads (internal/netdiag).
// Anything it could not read is absent and named in Unknown; it is never zero.
type NetDiagSnapshot struct {
	// Counters are cumulative; only their change over a window is judged.
	Counters map[string]uint64 `json:"counters,omitempty"`
	Links    []NetDiagLink     `json:"links,omitempty"`
	// DefaultLinks are the interfaces carrying the IPv4 default route.
	DefaultLinks []string      `json:"defaultLinks,omitempty"`
	Bonds        []NetDiagBond `json:"bonds,omitempty"`
	// RPFilter is the effective value per interface: the larger of "all" and
	// the interface's own setting.
	RPFilter map[string]int `json:"rpFilter,omitempty"`
	Clock    *NetDiagClock  `json:"clock,omitempty"`
	Unknown  []string       `json:"unknown,omitempty"`
}

// NetDiagLink is a physical or tunnel interface. Zero or empty means not read.
type NetDiagLink struct {
	Name string `json:"name"`
	// Kind is physical, vxlan, geneve or wireguard.
	Kind      string `json:"kind"`
	MTU       int    `json:"mtu,omitempty"`
	SpeedMbps int    `json:"speedMbps,omitempty"`
	Duplex    string `json:"duplex,omitempty"`
	OperState string `json:"operState,omitempty"`
}

// NetDiagBond is one /proc/net/bonding entry.
type NetDiagBond struct {
	Name   string             `json:"name"`
	Mode   string             `json:"mode,omitempty"`
	Slaves []NetDiagBondSlave `json:"slaves,omitempty"`
}

// NetDiagBondSlave is one member of a bond.
type NetDiagBondSlave struct {
	Name string `json:"name"`
	Up   bool   `json:"up"`
	// AggregatorID is set for 802.3ad bonds only.
	AggregatorID string `json:"aggregatorId,omitempty"`
}

// NetDiagClock is the kernel's clock discipline state (adjtimex).
type NetDiagClock struct {
	Synced     bool  `json:"synced"`
	MaxErrorUS int64 `json:"maxErrorUs"`
}
