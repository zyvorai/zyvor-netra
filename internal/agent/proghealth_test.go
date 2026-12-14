// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import "testing"

func TestProgNotConfigured(t *testing.T) {
	cases := []struct {
		name     string
		attached bool
		ifaces   []string
		shield   bool
		want     bool
	}{
		{"netra_xdp_ingress", false, nil, false, true},
		{"netra_xdp_shield", false, nil, false, true},
		{"netra_xdp_ingress", true, []string{"eth0"}, false, false},
		{"netra_xdp_shield", false, []string{"eth0"}, false, true},
		{"netra_xdp_ingress", false, []string{"eth0"}, true, true},
		{"netra_xdp_ingress", false, []string{"eth0"}, false, false}, // configured but failed to attach: genuinely detached
		{"netra_xdp_shield", false, []string{"eth0"}, true, false},
		{"netra_egress", false, nil, false, false},
	}
	for _, c := range cases {
		if got := progNotConfigured(c.name, c.attached, c.ifaces, c.shield); got != c.want {
			t.Errorf("%+v: got %v want %v", c, got, c.want)
		}
	}
}
