// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"errors"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

// A config apply that fails while the node is already enforcing leaves it
// enforcing, so the local lease deadline must survive. Clearing it left the
// Run loop with nothing to expire: with NETRA_FAILSAFE_AFTER=0, or while other
// syncs kept succeeding, enforcement outlived its lease.
func TestFailedApplyKeepsLocalLeaseDeadline(t *testing.T) {
	boom := func(models.EBPFFastPathConfig) error { return errors.New("boom") }
	ok := func(models.EBPFFastPathConfig) error { return nil }
	long, short := time.Now().Add(time.Hour), time.Now().Add(time.Minute)
	enforce := func(until time.Time) models.EBPFFastPathConfig {
		return models.EBPFFastPathConfig{Mode: "enforce", EnforceUntil: &until}
	}
	for name, tc := range map[string]struct {
		first, second, want time.Time
	}{
		"renewal keeps the lease already granted": {short, long, short},
		"shortened lease binds":                   {long, short, short},
	} {
		a := newOrderAgent(newFakeMaps())
		if err := a.applyConfigWith(enforce(tc.first), ok); err != nil {
			t.Fatal(err)
		}
		if err := a.applyConfigWith(enforce(tc.second), boom); err == nil {
			t.Fatal("expected error")
		}
		if !a.enforceUntil.Equal(tc.want) {
			t.Errorf("%s: enforceUntil = %v, want %v", name, a.enforceUntil, tc.want)
		}
	}
}
