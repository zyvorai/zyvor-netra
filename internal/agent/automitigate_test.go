// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"log/slog"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

// A node cut off from its controller must end auto-mitigate's caps and shield
// with the lease, and keep the operator's own.
func TestAutoMitigationEndsWithTheLeaseWithoutTheController(t *testing.T) {
	f := newFakeMaps()
	a := newOrderAgent(f)
	a.log = slog.New(slog.DiscardHandler)
	a.workloadByCgroup = map[uint64]models.WorkloadIdentity{
		1: {Namespace: "auto"},
		2: {Namespace: "operator"},
	}
	until := time.Now().Add(time.Minute)
	cfg := models.EBPFFastPathConfig{Mode: "enforce", EnforceUntil: &until,
		ConnRateLimits: []models.EBPFConnRateLimit{
			{Selector: models.EBPFWorkloadScope{Namespace: "auto"}, PerSecond: 10, CreatedBy: "automitigate"},
			{Selector: models.EBPFWorkloadScope{Namespace: "operator"}, PerSecond: 20, CreatedBy: "op"},
		},
		Shield: &models.ShieldConfig{Mode: "enforce", Generation: 2, ProtectAll: true, AutoPrev: &models.ShieldConfig{Mode: "off"}},
	}
	if err := a.applyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if err := a.applyConnRateLimits(cfg); err != nil {
		t.Fatal(err)
	}
	if n := len(f.get("conn_rate_limits").data); n != 2 || shieldMode(t, f) != 2 {
		t.Fatalf("under the lease: %d caps, shield %d", n, shieldMode(t, f))
	}

	past := time.Now().Add(-time.Second)
	a.autoCfg.EnforceUntil = &past
	a.expireAutoMitigation()

	caps := f.get("conn_rate_limits")
	if len(caps.data) != 1 || !caps.has(uint64(2)) {
		t.Fatalf("after the lease: %v", caps.data)
	}
	if got := shieldMode(t, f); got != 0 {
		t.Fatalf("shield mode = %d, want the one from before auto-mitigate", got)
	}
}
