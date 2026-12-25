//go:build linux

package agent

import (
	"fmt"
	"math"

	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/procmeta"
)

// applyCapabilityGate makes capgate_pids hold exactly the PIDs that currently
// match, gated behind the same NETRA_PROCMETA_ENABLED flag every other
// /proc-derived feature uses — this is a real expansion of what the agent
// reads from the host, same disclosure standard. When enabled and
// cfg.DeniedCapabilities is non-empty, it lists every PID currently on the
// node (procmeta.ListPIDs) and writes the ones whose effective capabilities
// intersect the configured deny set as a plain presence flag.
//
// The wanted set is built before the map is touched and reconciled with
// syncMap, so a process that stays denied is never briefly allowed and a
// failed scan leaves the previous set in place.
//
// This is a TOCTOU-caveated, agent-sourced signal, not a kernel credential
// read: a process's capabilities can change (drop or gain one) in the
// window between this scan and the socket() call socket4/socket6 actually
// checks capgate_pids against — see docs/capability-gated-deny.md.
func (a *Agent) applyCapabilityGate(cfg models.EBPFFastPathConfig) error {
	m := a.setMap("capgate_pids")
	if m == nil {
		return fmt.Errorf("map capgate_pids unavailable")
	}
	var want []entry[uint32, uint8]
	if a.procMetaEnabled && len(cfg.DeniedCapabilities) > 0 {
		pids, err := procmeta.ListPIDs()
		if err != nil {
			return err
		}
		for _, pid := range pids {
			meta, err := procMetaCache.Get(pid)
			if err != nil {
				continue
			}
			if pid > 0 && pid <= math.MaxInt32 && meta.Caps.HasAny(cfg.DeniedCapabilities...) {
				want = append(want, entry[uint32, uint8]{uint32(pid), 1})
			}
		}
	}
	return syncMap(m, a.fitPIDGate("capgate_pids", want))
}
