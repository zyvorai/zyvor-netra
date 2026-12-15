// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import "testing"

// A digit string too large for an int is malformed input and must fall back to
// the default, not wrap around to some other number.
func TestEnvIntOverflowFallsBack(t *testing.T) {
	t.Setenv("NETRA_TEST_INT", "18446744073709551617") // 2^64 + 1 wraps to 1
	if got := envInt("NETRA_TEST_INT", 20000); got != 20000 {
		t.Fatalf("envInt on an overflowing value = %d, want the default 20000", got)
	}
	t.Setenv("NETRA_TEST_INT", "250")
	if got := envInt("NETRA_TEST_INT", 7); got != 250 {
		t.Fatalf("envInt(250) = %d", got)
	}
	t.Setenv("NETRA_TEST_INT", "-5")
	if got := envInt("NETRA_TEST_INT", 7); got != 7 {
		t.Fatalf("envInt(-5) = %d, want default", got)
	}
}
