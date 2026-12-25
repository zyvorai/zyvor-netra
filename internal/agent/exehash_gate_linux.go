//go:build linux

// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agent

import (
	"fmt"
	"math"
	"strings"

	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/procmeta"
)

// applyExeHashGate makes exehash_pids hold exactly the PIDs whose executable
// digest (procmeta) is in BlockedExeHashes. Same build-then-reconcile and
// TOCTOU shape as applyCapabilityGate — fails open when not enforcing.
func (a *Agent) applyExeHashGate(cfg models.EBPFFastPathConfig) error {
	m := a.setMap("exehash_pids")
	if m == nil {
		return fmt.Errorf("map exehash_pids unavailable")
	}
	want := map[string]struct{}{}
	for _, h := range cfg.BlockedExeHashes {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			want[h] = struct{}{}
		}
	}
	var deny []entry[uint32, uint8]
	if a.procMetaEnabled && len(want) > 0 {
		pids, err := procmeta.ListPIDs()
		if err != nil {
			return err
		}
		tooLarge := 0
		for _, pid := range pids {
			meta, err := procMetaCache.Get(pid)
			if err != nil {
				continue
			}
			if meta.ExeTooLarge {
				tooLarge++
			}
			if meta.ExeHash == "" {
				continue
			}
			if _, ok := want[strings.ToLower(meta.ExeHash)]; ok && pid > 0 && pid <= math.MaxInt32 {
				deny = append(deny, entry[uint32, uint8]{uint32(pid), 1})
			}
		}
		if tooLarge > 0 {
			a.log.Warn("exe hash deny does not cover processes whose executable is too large to hash", "processes", tooLarge, "maxBytes", procmeta.MaxExeHashBytes)
		}
	}
	return syncMap(m, a.fitPIDGate("exehash_pids", deny))
}
