// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package store

import (
	"fmt"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

// The XDP shield has its own off/audit/enforce mode, independent of the global
// observe/enforce flag, so it does not stop on its own when an enforce lease
// ends. A change auto-mitigate makes to it under a lease must not outlive that
// lease, so the shield as it was before is kept in ShieldConfig.AutoPrev and put
// back when the lease ends.

func cloneShield(sh *models.ShieldConfig) *models.ShieldConfig {
	if sh == nil {
		return nil
	}
	c := *sh
	c.ProtectedIPv4 = append([]string(nil), sh.ProtectedIPv4...)
	c.ProtectedIPv6 = append([]string(nil), sh.ProtectedIPv6...)
	c.AutoPrev = cloneShield(sh.AutoPrev)
	return &c
}

func (s *Store) leaseActiveLocked(now time.Time) bool {
	return s.config.Mode == "enforce" && s.config.EnforceUntil != nil && now.Before(*s.config.EnforceUntil)
}

// SetShieldAuto is SetShield for auto-mitigate. It needs an active enforce
// lease, and it remembers the shield as it was before the first automatic change
// so the lease's end can restore it.
func (s *Store) SetShieldAuto(cfg models.ShieldConfig, actor string) (models.EBPFFastPathConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.normalizeLocked(now)
	if !s.leaseActiveLocked(now) {
		return cloneConfig(s.config), fmt.Errorf("shield changes by auto-mitigate need an active enforce lease")
	}
	before, auditLen := cloneConfig(s.config), s.auditMark()
	prev := cloneShield(s.config.Shield)
	prevGen := uint32(0)
	if prev != nil {
		prevGen = prev.Generation
	}
	var undo *models.ShieldConfig
	switch {
	case prev != nil && prev.AutoPrev != nil:
		undo = prev.AutoPrev // already automatic: the operator's shield is still the one to restore
	case prev != nil:
		undo = prev
	default:
		undo = &models.ShieldConfig{Mode: "off"}
	}
	next := cfg
	next.ProtectedIPv4 = append([]string(nil), cfg.ProtectedIPv4...)
	next.ProtectedIPv6 = append([]string(nil), cfg.ProtectedIPv6...)
	next.Generation = prevGen + 1
	next.AutoPrev = cloneShield(undo)
	s.config.Shield = &next
	s.config.Revision++
	s.appendAuditLocked(models.AuditEvent{At: now.UTC(), Actor: actor, Action: "ebpf.shield.set", Target: cfg.Mode,
		Details: map[string]any{"synPps": cfg.SynPPS, "udpPps": cfg.UDPPPS, "auto": true}})
	if err := s.persistLocked(); err != nil {
		s.config = before
		s.rollbackAuditLocked(auditLen)
		return cloneConfig(s.config), fmt.Errorf("%w: %v", ErrPersistence, err)
	}
	return cloneConfig(s.config), nil
}

// revertAutoShieldLocked puts the shield back as it was before auto-mitigate
// changed it, once no enforce lease is active. The generation moves forward so
// the agent replaces what it loaded. It is lazy like the rest of normalizeLocked:
// it runs when the config is read, and is persisted with the next write.
func (s *Store) revertAutoShieldLocked(now time.Time) {
	s.revertAutoRulesLocked(now)
	sh := s.config.Shield
	if sh == nil || sh.AutoPrev == nil || s.leaseActiveLocked(now) {
		return
	}
	restored := cloneShield(sh.AutoPrev)
	restored.AutoPrev = nil
	restored.Generation = sh.Generation + 1
	s.config.Shield = restored
	s.config.Revision++
	s.appendAuditLocked(models.AuditEvent{At: now.UTC(), Actor: "system", Action: "ebpf.shield.auto-revert", Target: restored.Mode,
		Details: map[string]any{"reason": "enforce lease ended"}})
}
