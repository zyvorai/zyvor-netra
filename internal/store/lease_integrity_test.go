// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package store

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/denyset"
	"github.com/zyvorai/netra/internal/models"
)

// A removal that cannot be persisted is rolled back. The rolled-back rule must
// still be the leased one: losing the lease would make the deny permanent.
func TestFailedRemovalDoesNotMakeALeasedDenyPermanent(t *testing.T) {
	cidr := models.EBPFCIDRRule{CIDR: "203.0.113.0/24", Direction: "egress"}
	port := models.EBPFPortRule{Port: 445, Protocol: "TCP", Direction: "ingress"}
	ruleID := func(s *Store, typ string) string {
		for _, r := range s.ListRules() {
			if r.Type == typ {
				return r.ID
			}
		}
		return ""
	}
	for name, remove := range map[string]func(*Store) error{
		"delete cidr": func(s *Store) error { _, err := s.DelCIDR(cidr, "ops"); return err },
		"delete port": func(s *Store) error { _, err := s.DelPortRule(port, "ops"); return err },
		"delete by id": func(s *Store) error {
			_, err := s.DeleteRule(ruleID(s, "cidr"), "ops")
			return err
		},
		"denyset removal": func(s *Store) error {
			leases, present, tok := s.DenysetPlanState()
			f, errs := denyset.Parse([]byte("netra-denyset/1\nname: x\nlease: 5m\n"))
			if errs != nil {
				return errs[0]
			}
			_, err := s.ApplyDenyset(ApplyRequest{Owner: "x", Actor: "a", Items: denyset.Diff(f, leases, present), Token: tok})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := New()
			if _, err := planApply(t, s, parseSet(t, "name: x\nlease: 5m\ndeny cidr 203.0.113.0/24 egress\ndeny port tcp 445 ingress\n"), "a", "", nil); err != nil {
				t.Fatal(err)
			}
			cidrID, portID := ruleID(s, "cidr"), ruleID(s, "port")
			time.Sleep(2 * time.Millisecond) // a re-created index entry would get a different time
			s.backend = &fileBackend{path: t.TempDir()}
			if err := remove(s); !errors.Is(err, ErrPersistence) {
				t.Fatalf("want ErrPersistence, got %v", err)
			}
			s.backend = nil
			if n := len(s.DenyLeases("x")); n != 2 {
				t.Fatalf("%d leases left after a failed removal: %+v", n, s.LeaseHistory("x", time.Time{}, 10))
			}
			if ruleID(s, "cidr") != cidrID || ruleID(s, "port") != portID {
				t.Fatal("rule IDs changed")
			}
			normalizeAt(s, time.Now().Add(time.Hour))
			if cfg := s.Config(); len(cfg.BlockedCIDRs) != 0 || len(cfg.BlockedPorts) != 0 {
				t.Fatalf("rules outlived their lease: %+v %+v", cfg.BlockedCIDRs, cfg.BlockedPorts)
			}
		})
	}
}

// Editing one rule into the value of another used to leave a duplicate value
// and an index entry that no delete could remove.
func TestPatchRuleRefusesAnotherRulesValue(t *testing.T) {
	s := New()
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		if _, err := s.AddBlocked(ip, "a"); err != nil {
			t.Fatal(err)
		}
	}
	ids := map[string]string{}
	for _, r := range s.ListRules() {
		ids[r.Value] = r.ID
	}
	rev := s.Config().Revision
	_, err := s.PatchRule(ids["203.0.113.1"], RuleEdit{Str: "203.0.113.2"}, "e")
	if err == nil || !strings.Contains(err.Error(), ids["203.0.113.2"]) {
		t.Fatalf("want a conflict naming the other rule, got %v", err)
	}
	cfg := s.Config()
	if !slices.Equal(cfg.BlockedIPv4, []string{"203.0.113.1", "203.0.113.2"}) || cfg.Revision != rev || len(s.FirewallRuleHistory("", 10)) != 0 {
		t.Fatalf("refused edit changed state: %+v", cfg)
	}
	// Writing a rule's own value back is not a conflict.
	if _, err := s.PatchRule(ids["203.0.113.1"], RuleEdit{Str: "203.0.113.1"}, "e"); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if _, err := s.DeleteRule(id, "e"); err != nil {
			t.Fatal(err)
		}
	}
	if left := s.ListRules(); len(left) != 0 {
		t.Fatalf("ghost rules: %+v", left)
	}
}

// Editing a rule whose lease already ended, before anything else had noticed,
// used to revive it as a permanent rule.
func TestPatchRuleCannotReviveAnExpiredLease(t *testing.T) {
	s := New()
	if _, err := planApply(t, s, parseSet(t, "name: x\nlease: 5m\ndeny cidr 203.0.113.0/24 egress\n"), "a", "", nil); err != nil {
		t.Fatal(err)
	}
	id := s.ListRules()[0].ID
	s.mu.Lock()
	for k, l := range s.denyLeases {
		l.ExpiresAt = time.Now().Add(-time.Second)
		s.denyLeases[k] = l
	}
	s.mu.Unlock()
	if _, err := s.PatchRule(id, RuleEdit{CIDR: models.EBPFCIDRRule{CIDR: "203.0.113.0/25", Direction: "egress"}}, "e"); err == nil {
		t.Fatal("edited an expired rule")
	}
	if got := s.Config().BlockedCIDRs; len(got) != 0 {
		t.Fatalf("expired deny came back: %+v", got)
	}
}
