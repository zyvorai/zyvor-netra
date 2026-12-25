// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agent

import (
	"time"

	"github.com/zyvorai/netra/internal/models"
)

// What auto-mitigate adds belongs to the enforce lease it was added under. Its
// deny rules and drop flags stop with the mode, but connection-rate caps and a
// tightened shield do not follow the mode, and the controller can only take
// them back from a node that still syncs with it. So the node ends them itself.

const autoMitigateActor = "automitigate"

func leaseActive(cfg models.EBPFFastPathConfig, now time.Time) bool {
	return cfg.Mode == "enforce" && cfg.EnforceUntil != nil && now.Before(*cfg.EnforceUntil)
}

// connRateRulesFor is the caps to apply now.
func connRateRulesFor(cfg models.EBPFFastPathConfig, now time.Time) []models.EBPFConnRateLimit {
	if leaseActive(cfg, now) {
		return cfg.ConnRateLimits
	}
	var out []models.EBPFConnRateLimit
	for _, r := range cfg.ConnRateLimits {
		if r.CreatedBy != autoMitigateActor {
			out = append(out, r)
		}
	}
	return out
}

// shieldFor is the shield to apply now: the one from before auto-mitigate
// changed it once the lease is over.
func shieldFor(cfg models.EBPFFastPathConfig, now time.Time) *models.ShieldConfig {
	if cfg.Shield != nil && cfg.Shield.AutoPrev != nil && !leaseActive(cfg, now) {
		return cfg.Shield.AutoPrev
	}
	return cfg.Shield
}

// expireAutoMitigation runs when the lease expires on this node.
func (a *Agent) expireAutoMitigation() {
	cfg := a.autoCfg
	if len(cfg.ConnRateLimits) > 0 {
		if err := a.applyConnRateLimits(cfg); err != nil {
			a.log.Error("auto-mitigate connection-rate local expiry", "error", err)
		}
	}
	if cfg.Shield != nil && cfg.Shield.AutoPrev != nil {
		if err := a.applyShield(shieldFor(cfg, time.Now())); err != nil {
			a.log.Error("auto-mitigate shield local expiry", "error", err)
		}
	}
}
