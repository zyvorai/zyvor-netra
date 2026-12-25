// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package store

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

// Rules auto-mitigate adds belong to the enforce lease they were added under.
// Without this they stayed configured and dropped again at the next enforce,
// and connection-rate caps, which ignore the mode, never stopped at all.
// s.autoRules holds their keys; an operator adding the same rule takes it over.

const autoActor = "automitigate"

func autoIPKey(typ, ip string) string { return typ + "|" + ip }

func autoSynDropKey(e models.EBPFSynDropEntry) string {
	return "syndrop|" + e.Direction + "|" + e.Address
}

// claimRuleLocked makes an operator's rule out of one auto-mitigate added. It
// reports whether there was anything to take over.
func (s *Store) claimRuleLocked(key string) bool {
	if !s.autoRules[key] {
		return false
	}
	delete(s.autoRules, key)
	return true
}

func (s *Store) markAutoLocked(key string) {
	if s.autoRules == nil {
		s.autoRules = map[string]bool{}
	}
	s.autoRules[key] = true
}

// autoLeaseLocked refuses an automatic rule when no enforce lease is running.
func (s *Store) autoLeaseLocked() error {
	now := time.Now()
	s.normalizeLocked(now)
	if !s.leaseActiveLocked(now) {
		return fmt.Errorf("rules added by auto-mitigate need an active enforce lease")
	}
	return nil
}

// revertAutoRulesLocked removes what auto-mitigate added once no enforce lease
// is active. Like the shield revert it is lazy: it runs when the config is read.
func (s *Store) revertAutoRulesLocked(now time.Time) {
	if len(s.autoRules) == 0 || s.leaseActiveLocked(now) {
		return
	}
	var removed []string
	drop := func(key string) bool {
		if !s.autoRules[key] {
			return false
		}
		removed = append(removed, key)
		return true
	}
	strs := func(in []string, typ string) []string {
		return slices.DeleteFunc(slices.Clone(in), func(v string) bool { return drop(autoIPKey(typ, v)) })
	}
	s.config.BlockedIPv4 = strs(s.config.BlockedIPv4, "ip4")
	s.config.BlockedIPv6 = strs(s.config.BlockedIPv6, "ip6")
	s.config.SynDrop = slices.DeleteFunc(slices.Clone(s.config.SynDrop), func(e models.EBPFSynDropEntry) bool { return drop(autoSynDropKey(e)) })
	s.config.ConnRateLimits = slices.DeleteFunc(slices.Clone(s.config.ConnRateLimits), func(r models.EBPFConnRateLimit) bool { return drop(r.ID) })
	// Marks of rules deleted by hand have nothing left to remove.
	s.autoRules = nil
	if len(removed) == 0 {
		return
	}
	sort.Strings(removed)
	s.config.Revision++
	s.reconcileRuleIndexLocked("system", now.UTC())
	s.appendAuditLocked(models.AuditEvent{At: now.UTC(), Actor: "system", Action: "ebpf.automitigate.revert", Target: "fast-path",
		Details: map[string]any{"rules": strings.Join(removed, ", "), "reason": "enforce lease ended"}})
}

// adoptAutoRulesLocked marks rules that a state file written before marks
// existed attributes to auto-mitigate. SYN-drop flags record no author and are
// left alone.
func (s *Store) adoptAutoRulesLocked() {
	for _, e := range s.ruleIndex {
		if e.CreatedBy == autoActor && (e.Type == "ip4" || e.Type == "ip6") {
			s.markAutoLocked(autoIPKey(e.Type, e.Key))
		}
	}
	for _, r := range s.config.ConnRateLimits {
		if r.CreatedBy == autoActor {
			s.markAutoLocked(r.ID)
		}
	}
}
