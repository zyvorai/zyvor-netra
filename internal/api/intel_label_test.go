// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import "testing"

func TestCleanLabelStripsControlCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"  vendor feed  ":       "vendor feed",
		"a\x1b[31mred\x1b[0m":   "a [31mred [0m",
		"line1\nline2\ttab\r":   "line1 line2 tab",
		"":                      "",
		"unicode ünïcödé stays": "unicode ünïcödé stays",
	} {
		if got := cleanLabel(in); got != want {
			t.Errorf("cleanLabel(%q) = %q, want %q", in, got, want)
		}
	}
}
