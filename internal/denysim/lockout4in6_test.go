// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package denysim

import "testing"

// The agent loads an IPv4-mapped IPv6 CIDR of /96 or longer as the IPv4 CIDR
// it names, so the lockout check must see it as IPv4 too.
func TestCheckLockoutIPv4MappedPrefixes(t *testing.T) {
	prot, err := ParseProtected("10.96.0.0/16, ::ffff:192.0.2.0/120, ::1, 10.96.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"::ffff:10.96.0.0/112", "::ffff:10.0.0.0/104", "::ffff:10.96.0.1/128", "::ffff:0.0.0.0/96", "192.0.2.0/24", "::1/128"} {
		lo, err := CheckLockout(Proposal{Kind: "cidr", Value: v}, prot)
		if err != nil {
			t.Fatal(err)
		}
		if lo.Risk != RiskLikely {
			t.Errorf("%s: risk %s, want likely", v, lo.Risk)
		}
	}
}
