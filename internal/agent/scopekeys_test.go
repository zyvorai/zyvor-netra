// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"reflect"
	"testing"
)

func TestStaleScopeKeys(t *testing.T) {
	want := map[uint64]struct{}{2: {}, 3: {}}
	if got := staleScopeKeys([]uint64{1, 2, 3, 4}, want); !reflect.DeepEqual(got, []uint64{1, 4}) {
		t.Fatalf("got %v", got)
	}
	if got := staleScopeKeys([]uint64{2, 3}, want); len(got) != 0 {
		t.Fatalf("nothing stale expected, got %v", got)
	}
	if got := staleScopeKeys([]uint64{7}, nil); !reflect.DeepEqual(got, []uint64{7}) {
		t.Fatalf("all stale when nothing wanted, got %v", got)
	}
}
