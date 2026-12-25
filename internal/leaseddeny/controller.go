// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package leaseddeny reconciles LeasedDeny resources into denyset leases.
//
// One resource is one lease. It ends at creationTimestamp + spec.ttl, whatever
// the controller does in between, and is never granted a second time: not
// after it expires, not after someone removes its rules, and not after the
// controller loses its state. To deny again, create a new resource.
package leaseddeny

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/zyvorai/netra/internal/api"
	"github.com/zyvorai/netra/internal/denyset"
	"github.com/zyvorai/netra/internal/kube"
	"github.com/zyvorai/netra/internal/store"
)

// ownerPrefix marks leases held for a LeasedDeny: crd:<name>/<uid>.
const ownerPrefix = "crd:"

const controllerActor = "leaseddeny-controller"

// Phases shown in status.phase.
const (
	PhaseActive  = "Active"
	PhasePending = "Pending" // refused for now; retried until the window ends
	PhaseExpired = "Expired"
	PhaseRevoked = "Revoked"
	PhaseInvalid = "Invalid"
)

// Cluster is the part of the Kubernetes API the controller uses.
type Cluster interface {
	ListLeasedDenies(ctx context.Context) ([]kube.LeasedDeny, error)
	PatchLeasedDenyStatus(ctx context.Context, name, uid string, st kube.LeasedDenyStatus) error
}

// Granter applies a grant through the API's rails (*api.Server).
type Granter interface {
	GrantDeclaredDeny(api.DeclaredGrant) error
}

// Controller reconciles on an interval. Run it on the leader only.
type Controller struct {
	Log     *slog.Logger
	Cluster Cluster
	Store   *store.Store
	Granter Granter
	// AllowBreakGlass honours spec.breakGlassReason. Off unless the operator
	// sets it: anyone who may create a LeasedDeny could otherwise waive rails.
	AllowBreakGlass bool
	Interval        time.Duration
	Now             func() time.Time // nil means time.Now
}

// Run reconciles until ctx ends.
func (c *Controller) Run(ctx context.Context) {
	every := c.Interval
	if every < time.Second {
		every = 5 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	lastErr := ""
	for {
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		err := c.Reconcile(rctx)
		cancel()
		// Log a failure when it changes, not on every tick.
		if msg := errText(err); msg != lastErr && ctx.Err() == nil {
			if err != nil {
				c.Log.Error("leaseddeny reconcile", "error", err)
			}
			lastErr = msg
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (c *Controller) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

// Reconcile makes one pass. A failed list changes nothing: an unreadable
// cluster must not look like every resource was deleted.
func (c *Controller) Reconcile(ctx context.Context) error {
	items, err := c.Cluster.ListLeasedDenies(ctx)
	if err != nil {
		return fmt.Errorf("list leaseddenies: %w", err)
	}
	// Oldest first, so two resources asking for one rule resolve the same way.
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i].Metadata, items[j].Metadata
		if !a.CreationTimestamp.Equal(b.CreationTimestamp) {
			return a.CreationTimestamp.Before(b.CreationTimestamp)
		}
		return a.Name < b.Name
	})
	live := map[string]bool{}
	for _, it := range items {
		if it.Metadata.DeletionTimestamp == nil {
			live[ownerOf(it)] = true
		}
	}
	var errs []error
	// Deletions first: this is how deleting a resource removes its rules, also
	// when the controller was down at the time.
	for _, o := range c.Store.DeclaredOwners(ownerPrefix) {
		if !live[o] {
			if err := c.Store.RevokeDeclared(o, controllerActor, "LeasedDeny deleted", true); err != nil {
				errs = append(errs, err)
			}
		}
	}
	for _, it := range items {
		if it.Metadata.DeletionTimestamp != nil {
			continue
		}
		st, err := c.reconcileOne(it)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", it.Metadata.Name, err))
		}
		if reflect.DeepEqual(st, it.Status) {
			continue
		}
		if err := c.Cluster.PatchLeasedDenyStatus(ctx, it.Metadata.Name, it.Metadata.UID, st); err != nil {
			errs = append(errs, fmt.Errorf("%s status: %w", it.Metadata.Name, err))
		}
	}
	return errors.Join(errs...)
}

func ownerOf(it kube.LeasedDeny) string {
	return ownerPrefix + it.Metadata.Name + "/" + it.Metadata.UID
}

// parse renders the spec as a denyset so both are validated by one parser.
func parse(spec kube.LeasedDenySpec) (*denyset.File, error) {
	// A value with a space, comment or option sign would change the line's
	// meaning, so it is refused before rendering.
	token := func(v string) (string, error) {
		if v == "" || strings.ContainsAny(v, "#=") || strings.IndexFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return "", fmt.Errorf("%q is not a valid value", v)
		}
		return v, nil
	}
	ttl, err := token(spec.TTL)
	if err != nil {
		return nil, fmt.Errorf("spec.ttl is required: %w", err)
	}
	if len(spec.Rules) == 0 {
		return nil, errors.New("spec.rules is empty")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nname: leaseddeny\nlease: %s\n", denyset.Version, ttl)
	for i, r := range spec.Rules {
		var fields []string
		set := 0
		if r.CIDR != "" {
			fields, set = []string{"cidr", r.CIDR}, set+1
		}
		if r.IP != "" {
			fields, set = []string{"ip", r.IP}, set+1
		}
		if r.Port != 0 {
			fields, set = []string{"port", r.Protocol, strconv.Itoa(r.Port)}, set+1
		}
		if set != 1 || (r.Port == 0 && r.Protocol != "") {
			return nil, fmt.Errorf("spec.rules[%d] needs exactly one of cidr, ip, or port with protocol", i)
		}
		b.WriteString("deny")
		for _, v := range append(fields, r.Direction) {
			if _, err := token(v); err != nil {
				return nil, fmt.Errorf("spec.rules[%d]: %w", i, err)
			}
			b.WriteString(" " + v)
		}
		b.WriteString("\n")
	}
	f, errs := denyset.Parse([]byte(b.String()))
	if len(errs) > 0 {
		// The first three lines are the header; rules start at line 4.
		if n := errs[0].Line - 4; n >= 0 {
			return nil, fmt.Errorf("spec.rules[%d]: %s", n, errs[0].Message)
		}
		return nil, errors.New(errs[0].Message)
	}
	return f, nil
}

// reconcileOne converges one resource and returns the status it should have.
func (c *Controller) reconcileOne(it kube.LeasedDeny) (kube.LeasedDenyStatus, error) {
	now := c.now()
	owner := ownerOf(it)
	st := it.Status
	st.ObservedGeneration = it.Metadata.Generation
	st.Conditions = append([]kube.Condition(nil), it.Status.Conditions...)

	set := func(phase, reason, msg string, active int) kube.LeasedDenyStatus {
		st.Phase, st.ActiveRules, st.Mode = phase, active, ""
		if active > 0 {
			st.Mode = c.Store.Config().Mode
		}
		ready, expired := "False", "False"
		if phase == PhaseActive && reason == "Active" {
			ready = "True"
		}
		if phase == PhaseExpired {
			expired = "True"
		}
		setCondition(&st, "Ready", ready, reason, msg, now)
		setCondition(&st, "Expired", expired, phase, "", now)
		return st
	}
	revoke := func(reason string) error {
		return c.Store.RevokeDeclared(owner, controllerActor, reason, false)
	}

	// spec is immutable in the CRD. A generation above 1 means that was not
	// enforced, and an edit must not stretch or change a granted lease.
	if it.Metadata.Generation > 1 {
		err := revoke("LeasedDeny spec changed")
		return set(PhaseInvalid, "SpecChanged", "spec is immutable; delete this resource and create a new one", 0), err
	}
	f, err := parse(it.Spec)
	if err != nil {
		return set(PhaseInvalid, "InvalidSpec", err.Error(), 0), revoke("LeasedDeny spec invalid")
	}
	ttl := time.Duration(f.LeaseSeconds) * time.Second
	if it.Metadata.CreationTimestamp.IsZero() {
		return set(PhaseInvalid, "InvalidSpec", "metadata.creationTimestamp is missing", 0), revoke("LeasedDeny has no creation time")
	}
	end := it.Metadata.CreationTimestamp.UTC().Add(ttl)
	grantEnd, granted := c.Store.DeclaredGrant(owner)
	if granted && grantEnd.Before(end) {
		end = grantEnd.UTC()
	}
	shown := end.Truncate(time.Second)
	if st.ExpiresAt == nil || !st.ExpiresAt.Equal(shown) {
		st.ExpiresAt = &shown
	}
	if !now.Before(end) {
		return set(PhaseExpired, "Expired", "the lease window ended; create a new resource to deny again", 0), revoke("lease expired")
	}

	active := func() kube.LeasedDenyStatus {
		held := c.Store.DenyLeases(owner)
		if st.GrantedAt == nil && len(held) > 0 {
			at := held[0].CreatedAt.UTC().Truncate(time.Second)
			st.GrantedAt = &at
		}
		switch {
		case len(held) == 0:
			return set(PhaseRevoked, "LeaseRevoked", "the rules were removed outside this resource and are not restored", 0)
		case len(held) < len(f.Rules):
			return set(PhaseActive, "PartiallyRevoked", fmt.Sprintf("%d of %d rules remain; the others were removed outside this resource", len(held), len(f.Rules)), len(held))
		}
		msg := "rules are enforced"
		if c.Store.Config().Mode != "enforce" {
			msg = "rules are staged; the fast path is in observe mode and drops nothing"
		}
		return set(PhaseActive, "Active", msg, len(held))
	}
	if granted {
		return active(), nil
	}
	if st.GrantedAt != nil {
		return set(PhaseRevoked, "LeaseLost", "the controller no longer has this lease (state was lost); it is not granted again", 0), revoke("lease state lost")
	}
	if it.Spec.BreakGlassReason != "" && !c.AllowBreakGlass {
		return set(PhasePending, "BreakGlassNotAllowed", "spec.breakGlassReason is set but the operator has not enabled break-glass for LeasedDeny", 0), nil
	}
	prev := ""
	if r := condition(it.Status, "Ready"); r != nil {
		prev = r.Reason
	}
	g := api.DeclaredGrant{Owner: owner, Actor: ownerPrefix + it.Metadata.Name, File: f, NotAfter: end, ConfirmRisk: it.Spec.ConfirmRisk, BreakGlass: it.Spec.BreakGlassReason, RecordReject: !strings.HasPrefix(prev, "lease_rail_")}
	err = c.Granter.GrantDeclaredDeny(g)
	var refused *api.DeclaredRefusal
	switch {
	case err == nil, errors.Is(err, store.ErrAlreadyGranted):
		return active(), nil
	case errors.As(err, &refused):
		return set(PhasePending, refused.Reason, refused.Message, 0), nil
	case errors.Is(err, store.ErrStale):
		return set(PhasePending, "StateChanged", "rules changed while applying; retrying", 0), nil
	}
	return set(PhasePending, "ApplyFailed", err.Error(), 0), err
}

func condition(st kube.LeasedDenyStatus, typ string) *kube.Condition {
	for i := range st.Conditions {
		if st.Conditions[i].Type == typ {
			return &st.Conditions[i]
		}
	}
	return nil
}

// setCondition keeps lastTransitionTime until the status value changes.
func setCondition(st *kube.LeasedDenyStatus, typ, status, reason, msg string, now time.Time) {
	n := kube.Condition{Type: typ, Status: status, Reason: reason, Message: msg, LastTransitionTime: now.Truncate(time.Second), ObservedGeneration: st.ObservedGeneration}
	if old := condition(*st, typ); old != nil {
		if old.Status == status {
			n.LastTransitionTime = old.LastTransitionTime
		}
		*old = n
		return
	}
	st.Conditions = append(st.Conditions, n)
}
