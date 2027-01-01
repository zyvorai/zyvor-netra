// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"encoding/binary"
	"testing"
)

func ports(src, dst uint16) []byte {
	k := make([]byte, 4)
	binary.BigEndian.PutUint16(k, src)
	binary.BigEndian.PutUint16(k[2:], dst)
	return k
}

func TestDropEphemeralPort(t *testing.T) {
	for _, c := range []struct {
		proto                      uint8
		src, dst, wantSrc, wantDst uint16
	}{
		{6, 40000, 443, 0, 443},
		{6, 443, 40000, 443, 0},
		{17, 50000, 53, 0, 53},
		{6, 40000, 50051, 40000, 50051}, // cannot tell which is the service
		{6, 8080, 9090, 8080, 9090},
		{1, 40000, 0, 40000, 0},
	} {
		k := ports(c.src, c.dst)
		dropEphemeralPort(k, c.proto, 0)
		if s, d := binary.BigEndian.Uint16(k), binary.BigEndian.Uint16(k[2:]); s != c.wantSrc || d != c.wantDst {
			t.Errorf("%+v: got %d %d", c, s, d)
		}
	}
}

func TestFlowSumsSurviveEviction(t *testing.T) {
	var g flowAggregator
	read := func(entries map[string]uint64) uint64 {
		g.begin()
		for key, packets := range entries {
			g.add([]byte(key), []byte("group"), flowCounts{packets, packets * 100, 0, 1})
		}
		rows := g.top(10)
		if len(rows) == 0 {
			return 0
		}
		return native.Uint64(rows[0].Val[0:8])
	}
	if got := read(map[string]uint64{"a": 5, "b": 3}); got != 8 {
		t.Fatalf("first read %d", got)
	}
	// a is evicted, b grows, c is new: the sum grows by 1 + 2.
	if got := read(map[string]uint64{"b": 4, "c": 2}); got != 11 {
		t.Fatalf("after eviction %d", got)
	}
	// An entry seen twice in one read counts once.
	g.begin()
	g.add([]byte("b"), []byte("group"), flowCounts{4})
	g.add([]byte("b"), []byte("group"), flowCounts{4})
	if rows := g.top(10); native.Uint64(rows[0].Val[0:8]) != 11 {
		t.Fatalf("repeat counted twice: %d", native.Uint64(rows[0].Val[0:8]))
	}
	if got := read(nil); got != 0 || len(g.sum) != 0 || len(g.raw) != 0 {
		t.Fatalf("state kept for gone flows: %d", got)
	}
}
