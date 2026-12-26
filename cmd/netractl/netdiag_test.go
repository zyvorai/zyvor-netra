// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/netdiag"
)

func TestPrintNetDiag(t *testing.T) {
	var b strings.Builder
	printNetDiag(&b, netdiag.Report{Nodes: []netdiag.NodeReport{{Node: "n1", Warming: true, Unknown: []string{"softnet_stat"}, Findings: []netdiag.Finding{{
		Severity: "warning", Title: "Link eth0 is half duplex", Evidence: []string{"duplex half"}, Hint: "Autonegotiate.", Commands: netdiag.Commands{Check: "ethtool 'eth0'"},
	}}}}})
	for _, want := range []string{"n1 (warming up", "[warning] Link eth0", "duplex half", "Autonegotiate.", "ethtool 'eth0'", "unknown (not zero): softnet_stat"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
	b.Reset()
	printNetDiag(&b, netdiag.Report{})
	if !strings.Contains(b.String(), "No node is reporting") {
		t.Fatal(b.String())
	}
}
