// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"testing"
	"time"
)

func TestEnvDurationRejectsNegative(t *testing.T) {
	t.Setenv("NETRA_T_DUR", "-5s")
	if got := envDuration("NETRA_T_DUR", 60*time.Second); got != 60*time.Second {
		t.Fatalf("negative duration must fall back, got %v", got)
	}
	t.Setenv("NETRA_T_DUR", "0")
	if got := envDuration("NETRA_T_DUR", 60*time.Second); got != 0 {
		t.Fatalf("zero stays zero (disables where documented), got %v", got)
	}
}

func TestEnvPositiveDuration(t *testing.T) {
	for _, v := range []string{"0", "-1s", "junk"} {
		t.Setenv("NETRA_T_DUR", v)
		if got := envPositiveDuration("NETRA_T_DUR", 30*time.Second); got != 30*time.Second {
			t.Fatalf("%q: want fallback, got %v", v, got)
		}
	}
}
