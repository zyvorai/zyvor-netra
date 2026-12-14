// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package bpfabi holds test helpers that read the BPF C sources, so Go
// mirrors of C constants can be checked against them.
package bpfabi

import (
	"os"
	"regexp"
	"strconv"
	"strings"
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

var (
	structRe = regexp.MustCompile(`(?s)struct\s+(\w+)\s*\{([^{}]*)\}\s*(__attribute__\(\(packed\)\))?`)
	fieldRe  = regexp.MustCompile(`^(struct\s+\w+|unsigned\s+\w+|\w+)\s+(.+)$`)
	scalar   = map[string]int{"__u8": 1, "char": 1, "__u16": 2, "__be16": 2, "__u32": 4, "__be32": 4, "int": 4, "__u64": 8}
)

// StructSizes returns sizeof for every plain struct in the given C files
// (scalar and array members, nested structs, optional packed attribute,
// natural alignment otherwise). Structs it cannot size are left out.
func StructSizes(t testing.TB, files ...string) map[string]int {
	t.Helper()
	bodies := map[string]string{}
	packed := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(b), "")
		s = regexp.MustCompile(`//[^\n]*`).ReplaceAllString(s, "")
		for _, m := range structRe.FindAllStringSubmatch(s, -1) {
			bodies[m[1]] = m[2]
			packed[m[1]] = m[3] != ""
		}
	}
	sizes := map[string][2]int{}
	var calc func(name string) (int, int, bool)
	calc = func(name string) (int, int, bool) {
		if v, ok := sizes[name]; ok {
			return v[0], v[1], true
		}
		body, ok := bodies[name]
		if !ok {
			return 0, 0, false
		}
		off, maxAlign := 0, 1
		for _, decl := range strings.Split(body, ";") {
			decl = strings.TrimSpace(decl)
			if decl == "" {
				continue
			}
			m := fieldRe.FindStringSubmatch(decl)
			if m == nil {
				return 0, 0, false
			}
			size, align := 0, 0
			if strings.HasPrefix(m[1], "struct") {
				var ok bool
				if size, align, ok = calc(strings.Fields(m[1])[1]); !ok {
					return 0, 0, false
				}
			} else if n, ok := scalar[m[1]]; ok {
				size, align = n, n
			} else {
				return 0, 0, false
			}
			for _, v := range strings.Split(m[2], ",") {
				count := 1
				if i := strings.Index(v, "["); i >= 0 {
					n, err := strconv.Atoi(strings.Trim(v[i:], "[] "))
					if err != nil {
						return 0, 0, false
					}
					count = n
				}
				a := align
				if packed[name] {
					a = 1
				}
				off = (off + a - 1) / a * a
				off += size * count
				if a > maxAlign {
					maxAlign = a
				}
			}
		}
		off = (off + maxAlign - 1) / maxAlign * maxAlign
		sizes[name] = [2]int{off, maxAlign}
		return off, maxAlign, true
	}
	out := map[string]int{}
	for name := range bodies {
		if s, _, ok := calc(name); ok {
			out[name] = s
		}
	}
	return out
}
