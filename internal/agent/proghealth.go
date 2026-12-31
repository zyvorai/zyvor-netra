// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import "strings"

// progNotConfigured reports whether a loaded program is intentionally left
// unattached by this node's configuration, so fleet coverage does not count it
// as detached. The TC pair needs interfaces (none by default beside a CNI). Of
// the XDP pair, neither attaches without XDP interfaces, and with the shield
// variant selected the plain ingress program stays unattached (and the shield
// stays unattached otherwise).
func progNotConfigured(name string, attached bool, tcIfaces, xdpIfaces []string, shield bool) bool {
	if attached {
		return false
	}
	switch name {
	case "netra_ingress", "netra_egress":
		return len(tcIfaces) == 0
	case "netra_xdp_ingress":
		return len(xdpIfaces) == 0 || shield
	case "netra_xdp_shield":
		return len(xdpIfaces) == 0 || !shield
	}
	return false
}

// tcInterfaces is where the TC datapath is meant to attach; NETRA_TCX=off
// means nowhere.
func (a *Agent) tcInterfaces() []string {
	if strings.EqualFold(env("NETRA_TCX", "auto"), "off") {
		return nil
	}
	return a.interfaces
}
