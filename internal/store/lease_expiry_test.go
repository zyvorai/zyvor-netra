// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package store

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

func auditCount(s *Store, action string) int {
	n := 0
	for _, e := range s.Audit(1000) {
		if e.Action == action {
			n++
		}
	}
	return n
}

func normalizeAt(s *Store, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.normalizeLocked(now)
}

func TestEnforceLeaseExpiresExactlyAtDeadline(t *testing.T) {
	s := New()
	if _, err := s.AddBlocked("203.0.113.10", "ops"); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.SetMode("enforce", time.Hour, "ops")
	if err != nil || cfg.EnforceUntil == nil || cfg.LeaseSeconds != 3600 {
		t.Fatalf("%+v %v", cfg, err)
	}
	deadline, rev := *cfg.EnforceUntil, cfg.Revision

	normalizeAt(s, deadline.Add(-time.Nanosecond))
	if s.config.Mode != "enforce" || s.config.Revision != rev {
		t.Fatalf("demoted before the deadline: %+v", s.config)
	}
	normalizeAt(s, deadline)
	got := s.Config()
	if got.Mode != "observe" || got.EnforceUntil != nil || got.LeaseSeconds != 0 {
		t.Fatalf("not back to observe at the deadline: %+v", got)
	}
	// Agents only re-apply on a revision change.
	if got.Revision != rev+1 {
		t.Fatalf("revision %d, want %d", got.Revision, rev+1)
	}
	// Mode expiry is not rule expiry: permanent rules stay configured.
	if !slices.Equal(got.BlockedIPv4, []string{"203.0.113.10"}) {
		t.Fatalf("rules changed: %v", got.BlockedIPv4)
	}
	normalizeAt(s, deadline.Add(time.Hour))
	if n := auditCount(s, "ebpf.lease.expired"); n != 1 {
		t.Fatalf("expiry audited %d times", n)
	}
}

func TestObserveClearsEnforceLease(t *testing.T) {
	s := New()
	if _, err := s.SetMode("enforce", time.Hour, "ops"); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.SetMode("observe", time.Hour, "ops")
	if err != nil || cfg.Mode != "observe" || cfg.EnforceUntil != nil || cfg.LeaseSeconds != 0 {
		t.Fatalf("%+v %v", cfg, err)
	}
}

func TestEnforceIsNotGrantedWhenItCannotBePersisted(t *testing.T) {
	s := New()
	s.backend = &fileBackend{path: t.TempDir()}
	if _, err := s.SetMode("enforce", time.Hour, "ops"); !errors.Is(err, ErrPersistence) {
		t.Fatalf("want ErrPersistence, got %v", err)
	}
	if cfg := s.Config(); cfg.Mode == "enforce" || cfg.EnforceUntil != nil {
		t.Fatalf("enforce survived a failed write: %+v", cfg)
	}
}

func TestDenyLeasesExpireIndependently(t *testing.T) {
	s := New()
	if _, err := s.AddCIDR(models.EBPFCIDRRule{CIDR: "192.0.2.0/24", Direction: "egress"}, "ops"); err != nil {
		t.Fatal(err)
	}
	f := parseSet(t, "name: x\nlease: 1h\ndeny cidr 203.0.113.0/24 egress lease=10m\ndeny cidr 198.51.100.0/24 egress\ndeny port tcp 445 ingress lease=10m\n")
	if _, err := planApply(t, s, f, "a", "", nil); err != nil {
		t.Fatal(err)
	}
	leases := s.DenyLeases("x") // soonest first
	if len(leases) != 3 {
		t.Fatalf("%+v", leases)
	}
	short, rev := leases[0].ExpiresAt, s.Config().Revision

	normalizeAt(s, short.Add(-time.Nanosecond))
	if len(s.denyLeases) != 3 || s.config.Revision != rev {
		t.Fatalf("expired early: %+v", s.denyLeases)
	}
	normalizeAt(s, short)
	cfg := s.Config()
	var cidrs []string
	for _, r := range cfg.BlockedCIDRs {
		cidrs = append(cidrs, r.CIDR)
	}
	if !slices.Equal(cidrs, []string{"192.0.2.0/24", "198.51.100.0/24"}) || len(cfg.BlockedPorts) != 0 {
		t.Fatalf("wrong rules after the short leases ended: %v %v", cidrs, cfg.BlockedPorts)
	}
	if cfg.Revision == rev {
		t.Fatal("revision not bumped; agents would keep the expired rules")
	}
	if len(s.DenyLeases("x")) != 1 || auditCount(s, "ebpf.denyset.lease.expire") != 2 {
		t.Fatalf("leases %+v", s.DenyLeases("x"))
	}
	for _, r := range s.ListRules() {
		if r.CIDR == "203.0.113.0/24" || r.Type == "port" {
			t.Fatalf("expired rule still listed: %+v", r)
		}
	}
}

func TestDenyLeaseThatEndedWhileDownIsRemovedAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := planApply(t, s, parseSet(t, "name: x\nlease: 1h\ndeny cidr 203.0.113.0/24 egress\ndeny cidr 198.51.100.0/24 egress lease=2h\n"), "a", "", nil); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	k := "cidr|egress|203.0.113.0/24"
	l := s.denyLeases[k]
	l.ExpiresAt = time.Now().Add(-time.Minute)
	s.denyLeases[k] = l
	err = s.persistLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	s.Close()

	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	cfg := s2.Config()
	if len(cfg.BlockedCIDRs) != 1 || cfg.BlockedCIDRs[0].CIDR != "198.51.100.0/24" || len(s2.DenyLeases("")) != 1 {
		t.Fatalf("%+v %+v", cfg.BlockedCIDRs, s2.DenyLeases(""))
	}
}

func TestDefaultDenyLeaseExpiresOnlyItsOwnSelector(t *testing.T) {
	s := New()
	a, b := models.EBPFWorkloadScope{Namespace: "a"}, models.EBPFWorkloadScope{Namespace: "b"}
	if _, err := s.SetNetPolDefaultDeny(a, true, time.Minute, "ops"); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.SetNetPolDefaultDeny(b, true, time.Hour, "ops")
	if err != nil {
		t.Fatal(err)
	}
	normalizeAt(s, *cfg.NetPolDefaultDenies[0].EnabledUntil)
	got := s.Config()
	if len(got.NetPolDefaultDenies) != 1 || got.NetPolDefaultDenies[0].Selector.Namespace != "b" || got.Revision != cfg.Revision+1 {
		t.Fatalf("%+v", got)
	}
}
