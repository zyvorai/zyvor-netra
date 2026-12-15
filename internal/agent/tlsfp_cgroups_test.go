// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"fmt"
	"sync"
	"testing"

	"github.com/zyvorai/netra/internal/tlsfp"
)

// The JA3 -> cgroup side table must stay bounded however many distinct
// fingerprints a client sends (the detector itself is capped at 2048).
func TestNoteTLSHelloCgroupIsBounded(t *testing.T) {
	a := &Agent{}
	for i := 0; i < 100000; i++ {
		a.noteTLSHelloCgroup(fmt.Sprintf("ja3-%d", i), uint64(i+1))
	}
	if n := len(a.tlsFPCgroups); n > 8192 {
		t.Fatalf("tlsFPCgroups grew to %d entries", n)
	}
}

// drainTLSFingerprints reads the side table while the ring-buffer reader writes
// it; run with -race.
func TestDrainTLSFingerprintsRacesWithNote(t *testing.T) {
	a := &Agent{tlsFP: tlsfp.NewDetector(16), workloadByCgroup: nil}
	a.tlsFP.Observe("", tlsfp.Fingerprint{JA3: "x"})
	a.noteTLSHelloCgroup("x", 1)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			a.noteTLSHelloCgroup(fmt.Sprintf("k%d", i), 2)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			_ = a.drainTLSFingerprints(10)
		}
	}()
	wg.Wait()
}
