// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package models

import "time"

// TuningSnapshot is what the agent reads for the tuning advisor
// (internal/tuning, docs/tuning-advisor.md). It is observe-only. A source that
// could not be read is absent from the maps and named in Unknown: absent never
// means zero.
type TuningSnapshot struct {
	// Sysctls holds the current values, keyed by sysctl name.
	Sysctls map[string]string `json:"sysctls,omitempty"`
	// Counters are cumulative kernel counters; only deltas over a window
	// justify a suggestion.
	Counters map[string]uint64 `json:"counters,omitempty"`
	// Values are current levels (table entries, allocated handles, ...).
	Values    map[string]uint64 `json:"values,omitempty"`
	Rings     []TuningRing      `json:"rings,omitempty"`
	Processes []TuningProcessFD `json:"processes,omitempty"`
	// ProcessScope is "host" when the fd scan sees the host's processes,
	// "agent-only" when it sees only the agent's own PID namespace.
	ProcessScope string `json:"processScope,omitempty"`
	// NetNS is "host", "container" or "unknown": the network namespace the
	// per-netns values were read in.
	NetNS   string   `json:"netns,omitempty"`
	Unknown []string `json:"unknown,omitempty"`
}

// TuningRing is one NIC's ethtool ring sizes (ETHTOOL_GRINGPARAM, read-only).
type TuningRing struct {
	Interface string `json:"interface"`
	RXCurrent uint32 `json:"rxCurrent"`
	RXMax     uint32 `json:"rxMax"`
}

// TuningProcessFD is one process's open file descriptors against its own soft
// limit. Comm only, never argv.
type TuningProcessFD struct {
	PID   uint32 `json:"pid"`
	Comm  string `json:"comm"`
	Open  uint64 `json:"open"`
	Limit uint64 `json:"limit"`
}

// TuningSample is one stored point of a node's cumulative counters.
type TuningSample struct {
	At             time.Time
	AgentStartedAt time.Time
	Counters       map[string]uint64
}
