// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package ebpfmaps

import (
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

func TestFormatPrintsExeHashEntries(t *testing.T) {
	rep := Build(models.EBPFFastPathConfig{BlockedExeHashes: []string{"abc123deadbeef"}}, time.Unix(0, 0))
	if rep.TotalEntries != 1 {
		t.Fatalf("total=%d", rep.TotalEntries)
	}
	var b strings.Builder
	Format(&b, rep)
	if !strings.Contains(b.String(), "abc123deadbeef") {
		t.Fatalf("a leased exe-hash deny is counted but never listed:\n%s", b.String())
	}
}
