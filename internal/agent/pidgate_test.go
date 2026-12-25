// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"log/slog"
	"testing"
)

func TestFitPIDGateKeepsWithinMapSize(t *testing.T) {
	a := newOrderAgent(newFakeMaps())
	a.log = slog.New(slog.DiscardHandler)
	want := make([]entry[uint32, uint8], pidGateMaxEntries+10)
	for i := range want {
		want[i] = entry[uint32, uint8]{uint32(i + 1), 1}
	}
	m := a.setMap("capgate_pids")
	m.(*fakeMap).cap = pidGateMaxEntries
	if err := syncMap(m, want); err == nil {
		t.Fatal("test premise: an oversized set does not fit")
	}
	if err := syncMap(m, a.fitPIDGate("capgate_pids", want)); err != nil {
		t.Fatal(err)
	}
	if n := len(m.(*fakeMap).data); n != pidGateMaxEntries {
		t.Fatalf("%d entries", n)
	}
}
