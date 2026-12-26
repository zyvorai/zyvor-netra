// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux

package agent

import (
	"golang.org/x/sys/unix"

	"github.com/zyvorai/netra/internal/ctstats"
	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/netdiag"
)

// timeError is adjtimex's TIME_ERROR: the clock is not synchronized.
const timeError = 5

func readNetDiag() *models.NetDiagSnapshot {
	s := netdiag.Collect("/")
	s.Unknown = ctstats.Fill(s.Unknown, s.Counters, map[string]string{"insert_failed": "conntrack.insert_failed"})
	// Modes 0 only reads; it needs no capability.
	var tx unix.Timex
	if state, err := unix.Adjtimex(&tx); err == nil {
		s.Clock = &models.NetDiagClock{Synced: state != timeError, MaxErrorUS: int64(tx.Maxerror)}
	} else {
		s.Unknown = append(s.Unknown, "clock synchronisation state")
	}
	return &s
}
