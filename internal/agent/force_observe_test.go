// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"testing"
	"time"
)

// A failed forceObserve must not forget the enforcement lease: the Run loop
// only retries the local expiry while enforceUntil is set, so clearing it before
// the config_map write succeeds leaves a stale deny state with nothing left to
// retry it.
func TestForceObserveFailureKeepsLeaseForRetry(t *testing.T) {
	until := time.Now().Add(-time.Second)
	a := &Agent{enforceUntil: until}
	if err := a.forceObserve(); err == nil {
		t.Fatal("expected an error with no collection")
	}
	if !a.enforceUntil.Equal(until) {
		t.Fatalf("enforceUntil = %v after failed forceObserve, want it kept (%v) so expiry is retried", a.enforceUntil, until)
	}
}
