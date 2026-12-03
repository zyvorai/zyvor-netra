// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"math"
	"net/url"
	"testing"
)

func TestQueryNativeIntClampsToInt32(t *testing.T) {
	for v, want := range map[string]int{
		"":                    7,
		"x":                   7,
		"0":                   0,
		"-600":                -600,
		"2147483647":          math.MaxInt32,
		"2147483648":          math.MaxInt32,
		"4294967296":          math.MaxInt32,
		"-2147483649":         math.MinInt32,
		"9223372036854775808": 7,
	} {
		if got := queryNativeInt(url.Values{"n": {v}}, "n", 7); got != want {
			t.Errorf("queryNativeInt(%q) = %d, want %d", v, got, want)
		}
	}
}
