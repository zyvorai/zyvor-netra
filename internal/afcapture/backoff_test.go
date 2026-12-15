// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package afcapture

import (
	"testing"
	"time"
)

func TestReadBackoffGrowsCapsAndResets(t *testing.T) {
	var b readBackoff
	if got := b.next(); got != readBackoffMin {
		t.Fatalf("first delay = %v, want %v", got, readBackoffMin)
	}
	prev := readBackoffMin
	for i := 0; i < 20; i++ {
		got := b.next()
		if got < prev || got > readBackoffMax {
			t.Fatalf("delay %v out of order/range (prev %v)", got, prev)
		}
		prev = got
	}
	if prev != readBackoffMax {
		t.Fatalf("delay did not cap: %v", prev)
	}
	b.reset()
	if got := b.next(); got != readBackoffMin {
		t.Fatalf("after reset = %v, want %v", got, time.Duration(readBackoffMin))
	}
}
