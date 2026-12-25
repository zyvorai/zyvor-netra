// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package store

import (
	"strings"
	"time"

	"github.com/zyvorai/netra/internal/leaserails"
	"github.com/zyvorai/netra/internal/models"
)

// DenyGuard judges the deny rules that a change adds to before, giving after.
// It runs with the store locked, so it must not call back into the store.
type DenyGuard func(rails leaserails.Config, before, after models.EBPFFastPathConfig, breakGlass string) leaserails.Decision

// RailError is a deny rule refused because it would take effect at once and it
// trips a configured safety rail. Nothing was changed.
type RailError struct {
	Decision leaserails.Decision
	// NetPol marks a NetPol v2 change, which takes effect in observe mode too.
	NetPol bool
}

func (e *RailError) Error() string { return "deny rule refused: " + e.Decision.Trips[0].Message }

// SetDenyGuard installs the check applied to deny rules added while enforcing.
func (s *Store) SetDenyGuard(g DenyGuard) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.denyGuard = g
}

// guardDenyLocked is called after s.config has been changed and before anything
// else is. A refusal restores before. In observe mode a rule drops nothing and
// is checked later, when enforcement starts.
func (s *Store) guardDenyLocked(before models.EBPFFastPathConfig, actor string, breakGlass []string) error {
	now := time.Now().UTC()
	if s.config.Mode != "enforce" || (s.config.EnforceUntil != nil && !now.Before(*s.config.EnforceUntil)) {
		return nil
	}
	return s.judgeDenyLocked(now, before, actor, breakGlass, false)
}

// guardNetPolLocked is guardDenyLocked for the NetPol v2 engine, whose deny
// rules drop traffic whatever the fast-path mode is.
func (s *Store) guardNetPolLocked(before models.EBPFFastPathConfig, actor string, breakGlass []string) error {
	return s.judgeDenyLocked(time.Now().UTC(), before, actor, breakGlass, true)
}

func (s *Store) judgeDenyLocked(now time.Time, before models.EBPFFastPathConfig, actor string, breakGlass []string, netpol bool) error {
	if s.denyGuard == nil {
		return nil
	}
	reason := ""
	if len(breakGlass) > 0 {
		reason = strings.TrimSpace(breakGlass[0])
	}
	d := s.denyGuard(s.rails, before, s.config, reason)
	if !d.Allowed() {
		s.config = before
		return &RailError{Decision: d, NetPol: netpol}
	}
	if d.BreakGlass {
		codes := make([]string, 0, len(d.Waived))
		for _, t := range d.Waived {
			codes = append(codes, t.Code)
		}
		s.leaseEventLocked(models.LeaseEvent{At: now, Action: "breakglass", Actor: actor, Owner: "enforce-mode", Rails: codes, Reason: reason})
		s.appendAuditLocked(models.AuditEvent{At: now, Actor: actor, Action: "ebpf.enforce.breakglass", Target: "enforce-mode", Details: map[string]any{"rails": codes, "reason": reason}})
	}
	return nil
}
