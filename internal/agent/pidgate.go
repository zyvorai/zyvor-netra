// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agent

// pidGateMaxEntries is max_entries of capgate_pids and exehash_pids in
// bpf/netra_tc.c.
const pidGateMaxEntries = 8192

// fitPIDGate cuts a PID deny set to what the map holds. Writing more failed
// the whole config apply, so enforcement never started (or the failsafe
// switched it off) because of how many processes matched one gate. The
// processes left out are not denied.
func (a *Agent) fitPIDGate(name string, want []entry[uint32, uint8]) []entry[uint32, uint8] {
	if len(want) <= pidGateMaxEntries {
		return want
	}
	a.log.Warn("too many matching processes; the rest are not denied", "map", name, "matched", len(want), "denied", pidGateMaxEntries)
	return want[:pidGateMaxEntries]
}
