// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import "testing"

func TestProgNotConfigured(t *testing.T) {
	cases := []struct {
		name     string
		attached bool
		ifaces   []string
		tc       []string
		shield   bool
		want     bool
	}{
		{"netra_xdp_ingress", false, nil, nil, false, true},
		{"netra_xdp_shield", false, nil, nil, false, true},
		{"netra_xdp_ingress", true, []string{"eth0"}, nil, false, false},
		{"netra_xdp_shield", false, []string{"eth0"}, nil, false, true},
		{"netra_xdp_ingress", false, []string{"eth0"}, nil, true, true},
		{"netra_xdp_ingress", false, []string{"eth0"}, nil, false, false}, // configured but failed to attach: genuinely detached
		{"netra_xdp_shield", false, []string{"eth0"}, nil, true, false},
		{"netra_egress", false, nil, nil, false, true},                // no TC interface: the default install
		{"netra_ingress", false, nil, []string{"eth0"}, false, false}, // configured but not attached
	}
	for _, c := range cases {
		if got := progNotConfigured(c.name, c.attached, c.tc, c.ifaces, c.shield); got != c.want {
			t.Errorf("%+v: got %v want %v", c, got, c.want)
		}
	}
}
