// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package report

import (
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

func TestMarkdownAuditLineCannotBreakOutOfItsCodeSpan(t *testing.T) {
	s := Build(Input{GeneratedAt: time.Unix(0, 0), Audit: []models.AuditEvent{
		{At: time.Unix(0, 0), Actor: "eve`\n## injected", Action: "policy.apply", Target: "ns/x"},
	}})
	md := Markdown(s)
	for _, l := range strings.Split(md, "\n") {
		if strings.HasPrefix(l, "## injected") {
			t.Fatalf("actor text started a heading:\n%s", md)
		}
	}
	for _, l := range strings.Split(md, "\n") {
		if strings.Contains(l, "policy.apply") && strings.Count(l, "`") != 2 {
			t.Fatalf("code span broken: %q", l)
		}
	}
}
