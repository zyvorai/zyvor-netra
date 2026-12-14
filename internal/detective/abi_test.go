// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package detective

import (
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/bpfabi"
)

// Every REASON_* code the datapath records into policy_drops must have a name
// here; otherwise the finding is reported as an unknown "reason-N".
func TestEveryCReasonCodeIsNamed(t *testing.T) {
	n := 0
	for name, v := range bpfabi.Defines(t, "../../bpf/netra_tc.c") {
		if !strings.HasPrefix(name, "REASON_") || v == 0 {
			continue
		}
		n++
		if ReasonName(uint8(v)) == "" {
			t.Errorf("%s=%d has no name in detective.reasonNames", name, v)
		}
	}
	if n < 15 {
		t.Fatalf("only found %d REASON_ defines", n)
	}
}
