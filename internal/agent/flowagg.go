// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/zyvorai/netra/internal/mapscan"
)

// The flow tables are keyed per connection, so a node with many short
// connections has tens of thousands of entries that differ only in the client's
// port, and a report capped by packets kept almost none of them. The entries are
// therefore summed without that port before the cap is applied.

// ephemeralPortMin is the bottom of Linux's default ip_local_port_range.
const ephemeralPortMin = 32768

// dropEphemeralPort zeroes the client side port of a flow key whose two ports
// start at off (network order). A port is only taken for the client's when it is
// ephemeral and the other one is not; when that cannot be told both stay.
func dropEphemeralPort(k []byte, protocol uint8, off int) {
	if protocol != 6 && protocol != 17 {
		return
	}
	src, dst := binary.BigEndian.Uint16(k[off:]), binary.BigEndian.Uint16(k[off+2:])
	switch {
	case src >= ephemeralPortMin && dst != 0 && dst < ephemeralPortMin:
		k[off], k[off+1] = 0, 0
	case dst >= ephemeralPortMin && src != 0 && src < ephemeralPortMin:
		k[off+2], k[off+3] = 0, 0
	}
}

// flowCounts is struct flow_value: packets, bytes, blocked, last_ns.
type flowCounts [4]uint64

type flowEntry struct {
	v    flowCounts
	scan uint64
}

// flowAggregator keeps the sums between reads. Adding up the live entries on
// each read would make a sum fall whenever the LRU evicts one, which the
// controller would take for a counter reset and count in full again. So each
// sum only grows, by what its entries gained, while any of them is alive.
type flowAggregator struct {
	raw, sum map[string]*flowEntry
	scan     uint64
}

func (g *flowAggregator) begin() {
	if g.raw == nil {
		g.raw, g.sum = map[string]*flowEntry{}, map[string]*flowEntry{}
	}
	g.scan++
}

// add folds one table entry into the sum for group.
func (g *flowAggregator) add(key []byte, group []byte, cur flowCounts) {
	s := g.sum[string(group)]
	if s == nil {
		s = &flowEntry{}
		g.sum[string(group)] = s
	}
	s.scan = g.scan
	r := g.raw[string(key)]
	if r == nil {
		r = &flowEntry{}
		g.raw[string(key)] = r
	}
	r.scan = g.scan
	for i := 0; i < 3; i++ {
		d := cur[i]
		if cur[i] >= r.v[i] {
			d -= r.v[i]
		}
		s.v[i] += d
	}
	s.v[3] = max(s.v[3], cur[3])
	r.v = cur
}

// top forgets what this read did not see and returns the n sums with the most
// packets, shaped like table rows.
func (g *flowAggregator) top(n int) []mapscan.Row {
	for k, e := range g.raw {
		if e.scan != g.scan {
			delete(g.raw, k)
		}
	}
	keys := make([]string, 0, len(g.sum))
	for k, e := range g.sum {
		if e.scan != g.scan {
			delete(g.sum, k)
			continue
		}
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if x, y := g.sum[a].v[0], g.sum[b].v[0]; x != y {
			if x > y {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	out := make([]mapscan.Row, 0, len(keys))
	for _, k := range keys {
		v := make([]byte, flowValSize)
		for i, x := range g.sum[k].v {
			native.PutUint64(v[i*8:], x)
		}
		out = append(out, mapscan.Row{Key: []byte(k), Val: v, Score: g.sum[k].v[0]})
	}
	return out
}

// topFlows reads the named flow table, sums its entries without the client
// port and returns the n busiest. protoAt and portsAt locate the protocol and
// the two ports in the key; skip drops entries the report leaves out.
func (a *Agent) topFlows(name string, g *flowAggregator, n, keySize, protoAt, portsAt int, skip func(k []byte) bool) ([]mapscan.Row, error) {
	m := a.collection.Maps[name]
	if m == nil {
		return nil, fmt.Errorf("%s unavailable", name)
	}
	if int(m.KeySize()) != keySize || int(m.ValueSize()) != flowValSize {
		return nil, fmt.Errorf("%s has key/value size %d/%d, the agent reads %d/%d", name, m.KeySize(), m.ValueSize(), keySize, flowValSize)
	}
	start := time.Now()
	g.begin()
	group := make([]byte, keySize)
	st, err := mapscan.Scan(m, func(k, v []byte) bool {
		if skip != nil && skip(k) {
			return true
		}
		copy(group, k)
		dropEphemeralPort(group, k[protoAt], portsAt)
		g.add(k, group, flowCounts{native.Uint64(v[0:8]), native.Uint64(v[8:16]), native.Uint64(v[16:24]), native.Uint64(v[24:32])})
		return true
	})
	a.recordScan(name, st, time.Since(start))
	if err = mapIterErr(err); err != nil {
		return nil, err
	}
	return g.top(n), nil
}
