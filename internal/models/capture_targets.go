// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package models

// CaptureTargets says which interfaces a node's packet capture can see. The
// two backends differ: eBPF needs its programs attached at agent start,
// AF_PACKET only needs an interface name.
type CaptureTargets struct {
	Interfaces     []string `json:"interfaces,omitempty"`     // AF_PACKET
	EBPFInterfaces []string `json:"ebpfInterfaces,omitempty"` // eBPF
}

// CaptureInterfaces returns the interfaces backend would capture on. An agent
// that does not report CaptureTargets captures on its configured interfaces.
func (r AgentReport) CaptureInterfaces(backend string) []string {
	switch {
	case r.Capture == nil:
		return r.Interfaces
	case backend == CaptureBackendAFPacket:
		return r.Capture.Interfaces
	}
	return r.Capture.EBPFInterfaces
}

// NoCaptureInterface explains why a capture cannot run on node.
func NoCaptureInterface(node, backend string) string {
	return "node " + node + " has no interface the " + backend + " capture can use, so it would record nothing: set agent.interfaces (NETRA_INTERFACES) and check the agent log for capture attach errors"
}
