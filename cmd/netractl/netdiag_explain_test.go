// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/faultexplain"
)

func TestPrintExplanations(t *testing.T) {
	var b strings.Builder
	printExplanations(&b, faultexplain.Report{
		NotChecked: []string{"n2: stale"},
		Explanations: []faultexplain.Explanation{{Node: "n1", Severity: "warning", What: "bad\x1b[2Jname", HowWeKnow: []string{"x +1"}, Timing: faultexplain.TimingSinceStart,
			Cause: "Not identified.", Confidence: faultexplain.ConfidenceLow, Verify: "nstat"}},
	})
	for _, want := range []string{"1. [warning] n1: bad?[2Jname", "running total, may be old", "Not identified. (confidence: low)", "verify      nstat", "not the same as healthy"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
	if strings.ContainsRune(b.String(), '\x1b') {
		t.Error("escape sequence reached the terminal")
	}
	b.Reset()
	printExplanations(&b, faultexplain.Report{})
	if !strings.Contains(b.String(), "No fault to explain") {
		t.Errorf("%q", b.String())
	}
}
