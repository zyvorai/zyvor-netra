// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package bpfabi holds test helpers that read the BPF C sources, so Go
// mirrors of C constants can be checked against them.
package bpfabi

import (
	"os"
	"regexp"
	"strconv"
	"testing"
)

var defineRe = regexp.MustCompile(`(?m)^#define\s+(\w+)\s+(\d+)\b`)

// Defines returns the integer #define values of a file under bpf/.
func Defines(t testing.TB, repoRel string) map[string]int {
	t.Helper()
	b, err := os.ReadFile(repoRel)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, m := range defineRe.FindAllStringSubmatch(string(b), -1) {
		n, _ := strconv.Atoi(m[2])
		out[m[1]] = n
	}
	return out
}
