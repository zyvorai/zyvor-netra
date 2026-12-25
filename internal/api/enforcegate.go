// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/zyvorai/netra/internal/denysim"
	"github.com/zyvorai/netra/internal/leaserails"
	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/store"
)

// enforceOwner labels refusals of the enforce-start gate on the lease timeline.
const enforceOwner = "enforce-mode"

// enforceGate applies the breadth and break-glass rails to every deny rule
// that is staged when enforcement starts.
//
// The denyset apply path already runs these rails, but a rule added directly
// (POST /api/v1/ebpf/cidr, /deny, /port, ...) never passes through it, and
// only the enforce-mode lease duration was checked when enforcement began. A
// catch-all CIDR could therefore be staged and enforced without a break-glass
// confirm, a breadth check or a lockout check. This gate closes that by
// checking the rules at the one moment they can start dropping traffic.
//
// Rules held by a denyset lease are skipped: they passed the rails when they
// were applied, with whatever break-glass that apply carried, and asking again
// at enforce start would double the confirmation. Lease count, actor rate and
// duration belong to lease creation and the mode
// request, so they are zeroed here. With no rail configured the gate does
// nothing, like every other rail. It reads the staged config and never
// mutates it.
func (s *Server) enforceGate(breakGlass string) leaserails.Decision {
	c := s.store.LeaseRails()
	c.MaxConcurrent, c.RateCount, c.MaxDuration = 0, 0, 0
	if !c.Enabled() {
		return leaserails.Decision{}
	}
	req := denyRailRequest(s.store.Config(), s.store.LeasedRuleKeys())
	req.BreakGlass = breakGlass
	return leaserails.Evaluate(c, req)
}

// denyAddGate is the same judgement for rules added while enforcement is
// already running, when nothing else would check them. Only the added rules are
// judged; breadth counts every rule, and only when an address rule was added.
func denyAddGate(c leaserails.Config, before, after models.EBPFFastPathConfig, breakGlass string) leaserails.Decision {
	c.MaxConcurrent, c.RateCount, c.MaxDuration = 0, 0, 0
	if !c.Enabled() {
		return leaserails.Decision{}
	}
	req := denyRailRequest(addedDenyRules(before, after), nil)
	req.BreakGlass = breakGlass
	if len(req.Resulting) > 0 {
		req.Resulting = denyRailRequest(after, nil).Resulting
	}
	return leaserails.Evaluate(c, req)
}

// addedDenyRules returns the address, CIDR and port denies in after that are
// not in before.
func addedDenyRules(before, after models.EBPFFastPathConfig) models.EBPFFastPathConfig {
	return models.EBPFFastPathConfig{
		BlockedIPv4:        added(before.BlockedIPv4, after.BlockedIPv4),
		BlockedIPv6:        added(before.BlockedIPv6, after.BlockedIPv6),
		BlockedIngressIPv4: added(before.BlockedIngressIPv4, after.BlockedIngressIPv4),
		BlockedIngressIPv6: added(before.BlockedIngressIPv6, after.BlockedIngressIPv6),
		BlockedCIDRs:       added(before.BlockedCIDRs, after.BlockedCIDRs),
		BlockedPorts:       added(before.BlockedPorts, after.BlockedPorts),
	}
}

func added[T comparable](before, after []T) []T {
	had := make(map[T]bool, len(before))
	for _, x := range before {
		had[x] = true
	}
	var out []T
	for _, x := range after {
		if !had[x] {
			out = append(out, x)
		}
	}
	return out
}

// denyRailRequest describes cfg's deny rules to the rails.
func denyRailRequest(cfg models.EBPFFastPathConfig, leased map[string]bool) leaserails.Request {
	prot, _ := protectedDestinations()
	req := leaserails.Request{}
	// addPrefix stages one IP or CIDR rule; protected-destination checks reuse
	// the same lockout test the deny preview and the denyset plan run.
	addPrefix := func(p netip.Prefix, dir string) {
		if !p.IsValid() {
			return
		}
		p = denysim.CanonPrefix(p)
		req.Resulting = append(req.Resulting, leaserails.Held{Prefix: p})
		op := leaserails.Op{Rule: ruleText(p.String(), dir), Prefix: p, CatchAll: p.Bits() == 0}
		kind, value := denysim.KindCIDR, p.String()
		if p.IsSingleIP() {
			kind, value = denysim.KindIP, p.Addr().String()
		}
		if lo, err := denysim.CheckLockout(denysim.Proposal{Kind: kind, Value: value, Direction: dir, Limit: 1}, prot); err == nil && lo.Risk != denysim.RiskNoneDetected {
			op.Protected = true
		}
		if op.CatchAll || op.Protected {
			req.Ops = append(req.Ops, op)
		}
	}
	addIPs := func(ips []string, dir string) {
		for _, raw := range ips {
			if a, err := netip.ParseAddr(raw); err == nil {
				addPrefix(netip.PrefixFrom(a, a.BitLen()), dir)
			}
		}
	}
	addIPs(cfg.BlockedIPv4, "egress")
	addIPs(cfg.BlockedIPv6, "egress")
	addIPs(cfg.BlockedIngressIPv4, "ingress")
	addIPs(cfg.BlockedIngressIPv6, "ingress")
	for _, r := range cfg.BlockedCIDRs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(r.CIDR)); err == nil {
			if leased["cidr|"+r.Direction+"|"+p.Masked().String()] {
				continue // applied through a denyset, so it already passed the rails
			}
			addPrefix(p.Masked(), r.Direction)
		}
	}
	for _, r := range cfg.BlockedPorts {
		if leased["port|"+r.Direction+"|"+r.Protocol+"|"+fmt.Sprint(r.Port)] {
			continue
		}
		p := denysim.Proposal{Kind: denysim.KindPort, Value: fmt.Sprint(r.Port), Port: r.Port, Protocol: r.Protocol, Direction: r.Direction, Limit: 1}
		if lo, err := denysim.CheckLockout(p, prot); err == nil && lo.Risk != denysim.RiskNoneDetected {
			req.Ops = append(req.Ops, leaserails.Op{Rule: ruleText(strings.ToLower(r.Protocol)+"/"+fmt.Sprint(r.Port), r.Direction), Protected: true})
		}
	}
	return req
}

func ruleText(what, dir string) string {
	if dir == "" {
		dir = "egress"
	}
	return "deny " + what + " " + dir
}

// breakGlassHeader carries the justification for adding a rule that trips a
// rail while enforcement is running.
const breakGlassHeader = "X-Netra-Break-Glass"

// rejectDenyAdd answers err if a safety rail refused the rule, and reports
// whether it did.
func (s *Server) rejectDenyAdd(w http.ResponseWriter, who string, err error) bool {
	var re *store.RailError
	if !errors.As(err, &re) {
		return false
	}
	d := re.Decision
	if err := s.store.RecordRailReject(who, enforceOwner, d); err != nil {
		s.metricsData.statePersistErrors.Add(1)
	}
	hint := ""
	if d.NeedsBreakGlass {
		hint = "; to add it anyway, resend with the " + breakGlassHeader + " header set to a justification of 8 to 200 characters, or switch to observe first"
	}
	codedError(w, railStatus(d), d.Trips[0].Code, "enforcement is running, rule not added: "+d.Trips[0].Message+hint,
		map[string]any{"trips": d.Trips, "breakGlassRequired": d.NeedsBreakGlass})
	return true
}

// rejectEnforceGate answers a refused enforce start with the stable rail code.
// It records the attempt on the lease timeline and audit log.
func (s *Server) rejectEnforceGate(w http.ResponseWriter, who string, d leaserails.Decision) {
	if err := s.store.RecordRailReject(who, enforceOwner, d); err != nil {
		s.metricsData.statePersistErrors.Add(1)
	}
	codedError(w, railStatus(d), d.Trips[0].Code, "enforcement not started: "+d.Trips[0].Message+gateHint(d),
		map[string]any{"trips": d.Trips, "breakGlassRequired": d.NeedsBreakGlass})
}

func gateHint(d leaserails.Decision) string {
	if d.NeedsBreakGlass {
		return `; to proceed anyway, resend the request with "breakGlass" set to a justification of 8 to 200 characters`
	}
	return ""
}
