// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

// X-Netra-Actor is client text that lands in every audit event, up to 1000 of
// them held in memory and written to the state file; an unbounded value lets one
// caller make the audit log megabytes per entry.
func TestActorHeaderIsBoundedAndPrintable(t *testing.T) {
	r := httptest.NewRequest("POST", "/x", nil)
	r.Header.Set("X-Netra-Actor", strings.Repeat("a", 500000))
	if got := actor(r); utf8.RuneCountInString(got) > 128 {
		t.Fatalf("actor is %d runes, want at most 128", utf8.RuneCountInString(got))
	}
	r.Header.Set("X-Netra-Actor", "ali\x1b[31mce\x00")
	if got := actor(r); strings.ContainsAny(got, "\x1b\x00") {
		t.Fatalf("actor kept control characters: %q", got)
	}
	r.Header.Set("X-Netra-Actor", "alice@example.com")
	if got := actor(r); got != "alice@example.com" {
		t.Fatalf("actor = %q", got)
	}
}
