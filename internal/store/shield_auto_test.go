// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package store

import (
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

func autoShield(mode string, syn uint32) models.ShieldConfig {
	return models.ShieldConfig{Mode: mode, ProtectAll: true, SynPPS: syn, BurstSeconds: 1}
}

func TestAutoShieldChangeIsUndoneWhenTheLeaseIsEndedByHand(t *testing.T) {
	s := New()
	if _, err := s.SetMode("enforce", time.Hour, "op"); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.SetShieldAuto(autoShield("enforce", 10000), "automitigate")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Shield == nil || cfg.Shield.Mode != "enforce" || cfg.Shield.SynPPS != 10000 {
		t.Fatalf("shield not applied: %+v", cfg.Shield)
	}
	gen := cfg.Shield.Generation
	cfg, err = s.SetMode("observe", 0, "op")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Shield == nil || cfg.Shield.Mode != "off" || cfg.Shield.SynPPS != 0 || cfg.Shield.AutoPrev != nil {
		t.Fatalf("shield still enforcing after the lease ended: %+v", cfg.Shield)
	}
	if cfg.Shield.Generation <= gen {
		t.Fatalf("generation %d did not advance past %d, so the agent could keep the old rules", cfg.Shield.Generation, gen)
	}
}

func TestAutoShieldChangeIsUndoneWhenTheLeaseExpires(t *testing.T) {
	s := New()
	if _, err := s.SetMode("enforce", 60*time.Millisecond, "op"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetShieldAuto(autoShield("enforce", 10000), "automitigate"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	cfg := s.Config() // reading the config is what expires a lease
	if cfg.Mode != "observe" {
		t.Fatalf("mode = %q, want observe after expiry", cfg.Mode)
	}
	if cfg.Shield == nil || cfg.Shield.Mode != "off" || cfg.Shield.SynPPS != 0 {
		t.Fatalf("shield still enforcing after the lease expired: %+v", cfg.Shield)
	}
}

// What the operator had before is what comes back, not a blank shield.
func TestAutoShieldRestoresTheOperatorsOwnShield(t *testing.T) {
	s := New()
	if _, err := s.SetShield(models.ShieldConfig{Mode: "audit", SynPPS: 50000, UDPPPS: 80000, BurstSeconds: 2, ProtectedIPv4: []string{"192.0.2.1"}}, "op"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetMode("enforce", time.Hour, "op"); err != nil {
		t.Fatal(err)
	}
	// Two automatic changes in a row: the second must not record the first as "before".
	if _, err := s.SetShieldAuto(models.ShieldConfig{Mode: "enforce", ProtectAll: true, SynPPS: 10000, UDPPPS: 80000, BurstSeconds: 2, ProtectedIPv4: []string{"192.0.2.1"}}, "automitigate"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetShieldAuto(models.ShieldConfig{Mode: "enforce", ProtectAll: true, SynPPS: 10000, UDPPPS: 20000, BurstSeconds: 2, ProtectedIPv4: []string{"192.0.2.1"}}, "automitigate"); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.SetMode("observe", 0, "op")
	if err != nil {
		t.Fatal(err)
	}
	sh := cfg.Shield
	if sh == nil || sh.Mode != "audit" || sh.SynPPS != 50000 || sh.UDPPPS != 80000 || sh.BurstSeconds != 2 || sh.ProtectAll || len(sh.ProtectedIPv4) != 1 {
		t.Fatalf("shield = %+v, want the operator's audit shield back", sh)
	}
}

// An operator's own change during the lease is theirs: it stays after the lease.
func TestOperatorShieldChangeStopsTheAutoRevert(t *testing.T) {
	s := New()
	if _, err := s.SetMode("enforce", time.Hour, "op"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetShieldAuto(autoShield("enforce", 10000), "automitigate"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetShield(models.ShieldConfig{Mode: "enforce", SynPPS: 7000}, "op"); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.SetMode("observe", 0, "op")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Shield == nil || cfg.Shield.Mode != "enforce" || cfg.Shield.SynPPS != 7000 {
		t.Fatalf("the operator's shield was reverted: %+v", cfg.Shield)
	}
}

func TestOperatorCannotSmuggleAutoPrevThroughSetShield(t *testing.T) {
	s := New()
	cfg, err := s.SetShield(models.ShieldConfig{Mode: "enforce", SynPPS: 5, AutoPrev: &models.ShieldConfig{Mode: "off"}}, "op")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Shield.AutoPrev != nil {
		t.Fatalf("AutoPrev accepted from a client: %+v", cfg.Shield.AutoPrev)
	}
}

func TestSetShieldAutoNeedsAnActiveLease(t *testing.T) {
	s := New()
	if _, err := s.SetShieldAuto(autoShield("enforce", 10000), "automitigate"); err == nil {
		t.Fatal("changed the shield with no enforce lease")
	}
	if s.Config().Shield != nil {
		t.Fatalf("shield changed anyway: %+v", s.Config().Shield)
	}
}
