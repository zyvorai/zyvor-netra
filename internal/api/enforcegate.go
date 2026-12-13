// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/zyvorai/netra/internal/denysim"
	"github.com/zyvorai/netra/internal/leaserails"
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
	cfg := s.store.Config()
	leased := s.store.LeasedRuleKeys()
	prot, _ := protectedDestinations()
	req := leaserails.Request{BreakGlass: breakGlass}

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
	return leaserails.Evaluate(c, req)
}

func ruleText(what, dir string) string {
	if dir == "" {
		dir = "egress"
	}
	return "deny " + what + " " + dir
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
