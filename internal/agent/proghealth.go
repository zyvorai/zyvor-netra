// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

// progNotConfigured reports whether a loaded program is intentionally left
// unattached by this node's configuration, so fleet coverage does not count it
// as detached. Only the XDP pair is optional: with no XDP interfaces nothing
// attaches either, and with the shield variant selected the plain ingress
// program stays unattached (and the shield stays unattached otherwise).
func progNotConfigured(name string, attached bool, xdpIfaces []string, shield bool) bool {
	if attached {
		return false
	}
	switch name {
	case "netra_xdp_ingress":
		return len(xdpIfaces) == 0 || shield
	case "netra_xdp_shield":
		return len(xdpIfaces) == 0 || !shield
	}
	return false
}
