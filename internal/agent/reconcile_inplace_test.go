// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

func delOps(log []string, name string) []string {
	var out []string
	for _, op := range log {
		if strings.HasPrefix(op, "del "+name+" ") {
			out = append(out, op)
		}
	}
	return out
}

func TestApplyNetPolKeepsWantedDenyKeysPresent(t *testing.T) {
	f := newFakeMaps()
	a := newOrderAgent(f)
	cfg := models.EBPFFastPathConfig{NetPolEnabled: true, NetPolDenies: []models.NetPolPeerDeny{{CgroupID: 7, PeerIPv4: "10.0.0.1", Port: 80, Protocol: "TCP", Direction: "egress"}}}
	if err := a.applyNetPol(cfg); err != nil {
		t.Fatal(err)
	}
	if len(f.get("netpol_deny4").data) == 0 {
		t.Fatal("deny map empty")
	}
	f.log = nil
	if err := a.applyNetPol(cfg); err != nil {
		t.Fatal(err)
	}
	if d := delOps(f.log, "netpol_deny4"); len(d) != 0 {
		t.Fatalf("a still-wanted deny key was deleted during re-apply: %v", d)
	}
}

func TestApplyShieldKeepsProtectedAddressesPresent(t *testing.T) {
	f := newFakeMaps()
	a := newOrderAgent(f)
	cfg := &models.ShieldConfig{Mode: "enforce", Generation: 3, ProtectedIPv4: []string{"10.1.1.1"}, ProtectedIPv6: []string{"fd00::1"}}
	if err := a.applyShield(cfg); err != nil {
		t.Fatal(err)
	}
	if len(f.get("shield_protected4").data) != 1 || len(f.get("shield_protected6").data) != 1 {
		t.Fatal("protected maps not populated")
	}
	f.log = nil
	if err := a.applyShield(cfg); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"shield_protected4", "shield_protected6"} {
		if d := delOps(f.log, n); len(d) != 0 {
			t.Fatalf("%s: wanted key deleted during re-apply: %v", n, d)
		}
	}
}

func TestApplyShieldNewGenerationPopulatedBeforeConfigFlip(t *testing.T) {
	f := newFakeMaps()
	a := newOrderAgent(f)
	if err := a.applyShield(&models.ShieldConfig{Mode: "enforce", Generation: 1, ProtectedIPv4: []string{"10.1.1.1"}}); err != nil {
		t.Fatal(err)
	}
	f.log = nil
	if err := a.applyShield(&models.ShieldConfig{Mode: "enforce", Generation: 2, ProtectedIPv4: []string{"10.1.1.1"}}); err != nil {
		t.Fatal(err)
	}
	cfgAt, firstPut, delAt := -1, -1, -1
	for i, op := range f.log {
		if strings.HasPrefix(op, "put shield_cfg") {
			cfgAt = i
		}
		if strings.HasPrefix(op, "put shield_protected4") && firstPut < 0 {
			firstPut = i
		}
		if strings.HasPrefix(op, "del shield_protected4") {
			delAt = i
		}
	}
	if cfgAt < 0 || firstPut < 0 || firstPut > cfgAt || delAt < cfgAt {
		t.Fatalf("new-generation keys must be added before shield_cfg flips and old ones removed after; log=%v", f.log)
	}
	if len(f.get("shield_protected4").data) != 1 {
		t.Fatalf("old-generation key not removed: %v", f.get("shield_protected4").data)
	}
}

func TestApplyConnRateLimitsKeepsWantedCgroupsPresent(t *testing.T) {
	f := newFakeMaps()
	a := newOrderAgent(f)
	a.workloadByCgroup = map[uint64]models.WorkloadIdentity{42: {Namespace: "prod", Pod: "web"}}
	cfg := models.EBPFFastPathConfig{ConnRateLimits: []models.EBPFConnRateLimit{{Selector: models.EBPFWorkloadScope{Namespace: "prod"}, PerSecond: 100}}}
	if err := a.applyConnRateLimits(cfg); err != nil {
		t.Fatal(err)
	}
	if !f.get("conn_rate_limits").has(uint64(42)) {
		t.Fatalf("limit not written: %v", f.get("conn_rate_limits").data)
	}
	f.log = nil
	if err := a.applyConnRateLimits(cfg); err != nil {
		t.Fatal(err)
	}
	if d := delOps(f.log, "conn_rate_limits"); len(d) != 0 {
		t.Fatalf("wanted limit deleted during re-apply: %v", d)
	}
}

func TestApplyConfigEnforceWithoutLiveLeaseStaysObserve(t *testing.T) {
	past := time.Now().Add(-time.Minute)
	future := time.Now().Add(time.Hour)
	for name, until := range map[string]*time.Time{"nil": nil, "expired": &past} {
		f := newFakeMaps()
		a := newOrderAgent(f)
		cfg := models.EBPFFastPathConfig{Mode: "enforce", EnforceUntil: until, BlockedIPv4: []string{"1.1.1.1"}}
		if err := a.applyConfigWith(cfg, func(models.EBPFFastPathConfig) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if got := f.get("config_map").data[uint32(0)]; got != uint32(0) {
			t.Fatalf("%s lease: enforce was written (%v); a lease-less or lapsed enforce must stay observe", name, got)
		}
		if !a.enforceUntil.IsZero() {
			t.Fatalf("%s lease: enforceUntil must stay unset", name)
		}
	}
	f := newFakeMaps()
	a := newOrderAgent(f)
	cfg := models.EBPFFastPathConfig{Mode: "enforce", EnforceUntil: &future}
	if err := a.applyConfigWith(cfg, func(models.EBPFFastPathConfig) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if f.get("config_map").data[uint32(0)] != uint32(1) {
		t.Fatal("a live lease must enforce")
	}
}
