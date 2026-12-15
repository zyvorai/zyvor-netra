// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import "testing"

func TestCarryPendingKeepsUndeliveredAndBounds(t *testing.T) {
	var pend []int
	if got := carryPending(&pend, []int{1, 2}); len(got) != 2 {
		t.Fatalf("first = %v", got)
	}
	// The tick failed: pend is not cleared, so the next tick re-sends 1,2 plus 3.
	got := carryPending(&pend, []int{3})
	if len(got) != 3 || got[0] != 1 || got[2] != 3 {
		t.Fatalf("second = %v, want [1 2 3]", got)
	}
	// An empty tick with nothing pending stays empty (no nil/len surprises).
	var none []int
	if got := carryPending(&none, nil); len(got) != 0 {
		t.Fatalf("empty = %v", got)
	}
	// Bounded: the oldest are dropped first.
	big := make([]int, maxPendingChanges+10)
	for i := range big {
		big[i] = i
	}
	var p2 []int
	got = carryPending(&p2, big)
	if len(got) != maxPendingChanges || got[0] != 10 || got[len(got)-1] != maxPendingChanges+9 {
		t.Fatalf("bound wrong: len=%d first=%d", len(got), got[0])
	}
}
