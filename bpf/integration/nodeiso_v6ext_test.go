// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux && bpfintegration

package bpfintegration

import (
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

// TestNodeIsolationV6ExtensionHeaders: the node-isolation parser does not walk
// IPv6 extension headers, so a packet carrying one has no parsed protocol or
// ports. It used to be judged against the allow-list as a portless packet of
// an unknown protocol and dropped in enforce mode even when its destination
// was allowed on a port. Such packets now fail open (as IPv4 non-first
// fragments already do); plain packets keep being judged normally.
func TestNodeIsolationV6ExtensionHeaders(t *testing.T) {
	iso := loadNodeIso(t)
	until := time.Now().Add(time.Hour)
	spec := &models.NodeIsolationSpec{PolicyID: "p", Revision: 1, Mode: models.NodeIsolationEnforce, LeaseUntil: &until,
		Rules: []models.NodeIsolationRule{{CIDR: "fd00:1::/32", Protocol: "tcp", PortFrom: 443, PortTo: 443}}}
	if err := iso.Apply(spec, nil, ""); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		frame []byte
		pass  bool
	}{
		{"control tcp/443 allowed", v6(6, "fd00:1::5", l4tcp(1000, 443, syn)), true},
		{"control tcp/444 dropped", v6(6, "fd00:1::5", l4tcp(1001, 444, syn)), false},
		{"hop-by-hop", v6(0, "fd00:1::5", make([]byte, 8)), true},
		{"routing", v6(43, "fd00:1::5", make([]byte, 8)), true},
		{"fragment header", v6(44, "fd00:1::5", make([]byte, 8)), true},
		{"esp", v6(50, "fd00:1::5", make([]byte, 8)), true},
		{"ah", v6(51, "fd00:1::5", make([]byte, 8)), true},
		{"destination options", v6(60, "fd00:1::5", make([]byte, 8)), true},
	}
	for _, c := range cases {
		want := uint32(tcActShot)
		if c.pass {
			want = tcActUnspec
		}
		if got := runFrame(t, iso, c.frame); got != want {
			t.Errorf("%-26s got %d want %d", c.name, got, want)
		}
	}
}
