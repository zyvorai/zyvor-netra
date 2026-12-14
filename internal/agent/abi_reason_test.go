// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agent

import (
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/bpfabi"
)

func TestEveryCReasonCodeIsNamedByTheAgent(t *testing.T) {
	d := bpfabi.Defines(t, "../../bpf/netra_tc.c")
	for name, v := range d {
		if strings.HasPrefix(name, "REASON_") && v != 0 && reasonName(byte(v)) == "" {
			t.Errorf("%s=%d has no name in reasonName", name, v)
		}
	}
	for name, want := range map[string]byte{"HOOK_TC": 1, "HOOK_CGROUP": 2, "HOOK_XDP": 3, "HOOK_SOCKET": 4, "HOOK_SOCKOPS": 5} {
		if int(want) != d[name] || hookName(want) == "unknown" {
			t.Errorf("%s drifted: C=%d", name, d[name])
		}
	}
	for name, v := range d {
		if strings.HasPrefix(name, "EVT_") && eventName(byte(v)) == "event" {
			t.Errorf("%s=%d has no name in eventName", name, v)
		}
	}
}
