// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dropreason

import (
	"os"
	"testing"

	"github.com/zyvorai/netra/internal/tpformat"
)

func table(t *testing.T, fixture string) *Table {
	t.Helper()
	b, err := os.ReadFile("../tpformat/testdata/" + fixture)
	if err != nil {
		t.Fatal(err)
	}
	f, err := tpformat.Parse(string(b))
	if err != nil {
		t.Fatal(err)
	}
	tbl := FromFormat(f)
	if tbl == nil {
		t.Fatalf("%s: no table", fixture)
	}
	return tbl
}

// The numbering is the running kernel's: the same name has a different value on
// 6.8 and 6.17, so no fixed table can be right for both.
func TestNamesComeFromTheKernel(t *testing.T) {
	for fixture, want := range map[string]map[uint32]string{
		"linux-6.8-kfree_skb.format":  {2: "not-specified", 3: "no-socket", 8: "netfilter-drop", 999999: "reason #999999"},
		"linux-6.17-kfree_skb.format": {2: "not-specified", 3: "no-socket", 12: "netfilter-drop"},
	} {
		tbl := table(t, fixture)
		for reason, name := range want {
			if got := tbl.Name(reason); got != name {
				t.Errorf("%s: Name(%d) = %q, want %q", fixture, reason, got, name)
			}
		}
	}
}

func TestNoTableNamesByNumber(t *testing.T) {
	var tbl *Table
	if got := tbl.Name(3); got != "reason #3" {
		t.Fatalf("got %q", got)
	}
}
