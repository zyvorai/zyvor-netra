// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"errors"
	"strings"
	"time"

	"github.com/zyvorai/netra/internal/denyset"
	"github.com/zyvorai/netra/internal/denysim"
	"github.com/zyvorai/netra/internal/store"
)

// DeclaredGrant is a one-time leased deny asked for by a LeasedDeny resource.
type DeclaredGrant struct {
	// Owner labels the leases. It contains ':' and '/', which a denyset file
	// name cannot, so no denyset apply can extend or take over these leases.
	Owner       string
	Actor       string
	File        *denyset.File
	NotAfter    time.Time
	ConfirmRisk string
	BreakGlass  string
	// RecordReject puts a rail refusal on the timeline and audit log. The
	// caller sets it only when the refusal is new, so a retry is not logged.
	RecordReject bool
}

// DeclaredRefusal is why a grant was not made. Nothing changed.
type DeclaredRefusal struct{ Reason, Message string }

func (e *DeclaredRefusal) Error() string { return e.Reason + ": " + e.Message }

// declaredRateKey is shared by every resource: the controller cannot tell who
// created one, so splitting the rate rail by name would let a caller evade it.
const declaredRateKey = "crd:leaseddeny"

// GrantDeclaredDeny applies g through the same plan, lockout check, safety
// rails and store write as POST /api/v1/ebpf/denysets/apply. It never changes
// the mode and never takes over a rule it does not own.
func (s *Server) GrantDeclaredDeny(g DeclaredGrant) error {
	f := *g.File
	f.Name = g.Owner
	plan := s.buildDenysetPlan(&f, g.Actor, declaredRateKey, g.BreakGlass)
	for _, it := range plan.Items {
		switch it.Action {
		case denyset.ActionSkip:
			return &DeclaredRefusal{"RuleConflict", it.Summary + ": " + it.Note}
		case denyset.ActionAdd:
			// The API asks a person to confirm a plan that likely cuts a
			// protected path; the resource must say so itself.
			if it.Lockout != nil && it.Lockout.Risk == denysim.RiskLikely && !strings.EqualFold(g.ConfirmRisk, "critical") {
				return &DeclaredRefusal{"RiskConfirmationRequired", it.Summary + " likely cuts off a protected destination; set spec.confirmRisk: critical to deny it anyway"}
			}
		}
	}
	if !plan.Rails.Allowed() {
		if g.RecordReject {
			s.metricsData.denysetRejects.Add(1)
			if err := s.store.RecordRailReject(g.Actor, g.Owner, plan.Rails); err != nil {
				s.metricsData.statePersistErrors.Add(1)
			}
		}
		return &DeclaredRefusal{plan.Rails.Trips[0].Code, plan.Rails.Trips[0].Message}
	}
	_, err := s.store.ApplyDenyset(store.ApplyRequest{Owner: g.Owner, Actor: g.Actor, RateKey: declaredRateKey, Items: plan.itemsRaw, Protected: plan.protected, BreakGlass: g.BreakGlass, Token: plan.token, Once: true, NotAfter: g.NotAfter})
	var re *store.RailsError
	switch {
	case errors.As(err, &re):
		s.metricsData.denysetRejects.Add(1)
		return &DeclaredRefusal{re.Decision.Trips[0].Code, re.Decision.Trips[0].Message}
	case errors.Is(err, store.ErrPersistence):
		s.metricsData.statePersistErrors.Add(1)
		return err
	case err != nil:
		return err
	}
	s.metricsData.denysetApplies.Add(1)
	return nil
}
