// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package store

import (
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

// Declared leases belong to a resource kept outside the controller (a
// LeasedDeny). The store remembers that an owner was granted its lease, in the
// same write as the lease itself, so it can never be granted a second one.

// ErrAlreadyGranted means a once-only owner already had its lease.
var ErrAlreadyGranted = errors.New("this owner was already granted its lease")

// DeclaredGrant reports whether owner was granted a lease, and until when.
func (s *Store) DeclaredGrant(owner string) (time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.declaredGrants[owner]
	return t, ok
}

// DeclaredOwners returns every owner with the prefix that holds a lease or a
// grant record.
func (s *Store) DeclaredOwners(prefix string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.normalizeLocked(time.Now())
	set := map[string]bool{}
	for _, l := range s.denyLeases {
		set[l.Owner] = true
	}
	for o := range s.declaredGrants {
		set[o] = true
	}
	var out []string
	for o := range set {
		if strings.HasPrefix(o, prefix) {
			out = append(out, o)
		}
	}
	sort.Strings(out)
	return out
}

// RevokeDeclared removes the rules owner still holds. It runs no safety rail:
// removal only loosens, and a rail must never keep a deny in place. forget
// drops the grant record, for a resource that no longer exists.
func (s *Store) RevokeDeclared(owner, actor, reason string, forget bool) error {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.normalizeLocked(now)
	held := s.denyLeasesLocked(owner)
	_, granted := s.declaredGrants[owner]
	if owner == "" || (len(held) == 0 && !(forget && granted)) {
		return nil
	}
	before, auditLen := cloneConfig(s.config), s.auditMark()
	leases, grants := maps.Clone(s.denyLeases), maps.Clone(s.declaredGrants)
	events, counts, rev := append([]models.LeaseEvent(nil), s.leaseEvents...), maps.Clone(s.leaseCounts), s.leaseRev
	restoreIndex := s.snapshotRuleIndexLocked()
	changed := false
	for _, l := range held {
		if s.removeDenyRuleLocked(l.Type, l.Key) {
			changed = true
		}
		delete(s.denyLeases, l.Type+"|"+l.Key)
		s.leaseEventLocked(models.LeaseEvent{At: now, Action: "revoke", Actor: actor, Owner: owner, Rule: l.Summary, Reason: reason})
		s.appendAuditLocked(models.AuditEvent{At: now, Actor: actor, Action: "ebpf.denyset.lease.revoke", Target: l.Summary, Details: map[string]any{"owner": owner, "reason": reason}})
	}
	if forget {
		delete(s.declaredGrants, owner)
	}
	if changed {
		s.config.Revision++
		s.reconcileRuleIndexLocked(actor, now)
	}
	s.leaseRev++
	if err := s.persistLocked(); err != nil {
		s.config, s.denyLeases, s.declaredGrants = before, leases, grants
		s.leaseEvents, s.leaseCounts, s.leaseRev = events, counts, rev
		s.rollbackAuditLocked(auditLen)
		restoreIndex()
		return fmt.Errorf("%w: %v", ErrPersistence, err)
	}
	return nil
}
