// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package ctstats

import (
	"encoding/binary"
	"errors"
	"maps"
	"slices"
	"testing"
)

func message(values map[uint16]uint32) []byte {
	b := []byte{0, 0, 0, 0} // nfgenmsg
	for typ, v := range values {
		b = binary.NativeEndian.AppendUint16(b, 8)
		b = binary.NativeEndian.AppendUint16(b, typ)
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

func TestParseSumsCPUs(t *testing.T) {
	sums := map[string]uint64{}
	for _, m := range [][]byte{message(map[uint16]uint32{2: 7, 9: 3, 10: 1, 11: 0}), message(map[uint16]uint32{9: 4, 10: 2, 14: 99})} {
		if err := parse(m, sums); err != nil {
			t.Fatal(err)
		}
	}
	if want := (map[string]uint64{"insert_failed": 7, "drop": 3, "early_drop": 0}); !maps.Equal(sums, want) {
		t.Fatalf("%v, want %v", sums, want)
	}
	for _, bad := range [][]byte{{0}, {0, 0, 0, 0, 200, 0, 9, 0}} {
		if parse(bad, sums) == nil {
			t.Fatalf("%v parsed", bad)
		}
	}
}

func TestFill(t *testing.T) {
	names := map[string]string{"insert_failed": "nf.insert_failed", "drop": "nf.drop"}
	ok := func() (map[string]uint64, error) {
		return map[string]uint64{"insert_failed": 5, "drop": 2, "early_drop": 1}, nil
	}

	counters := map[string]uint64{}
	got := fill([]string{"a", Unknown, "b"}, counters, names, ok)
	if !slices.Equal(got, []string{"a", "b"}) || !maps.Equal(counters, map[string]uint64{"nf.insert_failed": 5, "nf.drop": 2}) {
		t.Fatalf("%v %v", got, counters)
	}

	counters = map[string]uint64{}
	got = fill([]string{Unknown}, counters, names, func() (map[string]uint64, error) { return nil, errors.New("no") })
	if !slices.Equal(got, []string{Unknown}) || len(counters) != 0 {
		t.Fatalf("a failed read must stay unknown: %v %v", got, counters)
	}

	fill(nil, counters, names, func() (map[string]uint64, error) { t.Fatal("read although /proc had them"); return nil, nil })
}
