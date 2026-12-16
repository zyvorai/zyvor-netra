// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

// A protected set that fills its map must still be able to move to a new
// generation: the keys carry the generation, so old and new need room at once.
func TestApplyShieldFullMapTakesNewGeneration(t *testing.T) {
	f := newFakeMaps()
	a := &Agent{mapSrc: f.src}
	f.get("shield_cfg")
	pm := f.get("shield_protected4")
	pm.cap = 2
	cfg := func(gen uint32, ips ...string) *models.ShieldConfig {
		return &models.ShieldConfig{Generation: gen, Mode: "enforce", ProtectedIPv4: ips}
	}
	if err := a.applyShield(cfg(1, "10.0.0.1", "10.0.0.2")); err != nil {
		t.Fatalf("gen 1: %v", err)
	}
	if len(pm.data) != 2 {
		t.Fatalf("gen 1 keys = %d", len(pm.data))
	}
	if err := a.applyShield(cfg(2, "10.0.0.1", "10.0.0.3")); err != nil {
		t.Fatalf("gen 2 on a full map: %v", err)
	}
	if len(pm.data) != 2 {
		t.Fatalf("gen 2 keys = %d, want 2 (stale generation evicted)", len(pm.data))
	}
	for k := range pm.data {
		if k.(shieldKey4).Generation != 2 {
			t.Fatalf("stale key left behind: %+v", k)
		}
	}
}
