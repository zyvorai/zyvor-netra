// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

// fakeMaps is an in-memory stand-in for the BPF maps that records every
// operation in one global order, so tests can assert what a packet running
// between two operations would observe.
type fakeMaps struct {
	maps map[string]*fakeMap
	log  []string
	// after, when set, runs after every Put/Delete with the op index.
	after func(op string)
}

type fakeMap struct {
	f    *fakeMaps
	name string
	data map[any]any
	cap  int // 0 = unlimited
}

func newFakeMaps() *fakeMaps { return &fakeMaps{maps: map[string]*fakeMap{}} }

func (f *fakeMaps) get(name string) *fakeMap {
	m := f.maps[name]
	if m == nil {
		m = &fakeMap{f: f, name: name, data: map[any]any{}}
		f.maps[name] = m
	}
	return m
}

func (f *fakeMaps) src(name string) mapOps { return f.get(name) }

func (f *fakeMaps) record(op string) {
	f.log = append(f.log, op)
	if f.after != nil {
		f.after(op)
	}
}

func (m *fakeMap) Put(k, v any) error {
	if _, ok := m.data[k]; !ok && m.cap > 0 && len(m.data) >= m.cap {
		return errors.New("map full")
	}
	m.data[k] = v
	m.f.record(fmt.Sprintf("put %s %v", m.name, k))
	return nil
}

func (m *fakeMap) Delete(k any) error {
	delete(m.data, k)
	m.f.record(fmt.Sprintf("del %s %v", m.name, k))
	return nil
}

func (m *fakeMap) Iterate() mapIter {
	it := &fakeIter{}
	for k, v := range m.data {
		it.keys = append(it.keys, k)
		it.vals = append(it.vals, v)
	}
	return it
}

type fakeIter struct {
	keys, vals []any
	i          int
}

func (it *fakeIter) Next(k, v any) bool {
	if it.i >= len(it.keys) {
		return false
	}
	reflect.ValueOf(k).Elem().Set(reflect.ValueOf(it.keys[it.i]))
	reflect.ValueOf(v).Elem().Set(reflect.ValueOf(it.vals[it.i]))
	it.i++
	return true
}
func (it *fakeIter) Err() error { return nil }

func (m *fakeMap) has(k any) bool { _, ok := m.data[k]; return ok }

func ip4(s string) [4]byte {
	var q [4]byte
	copy(q[:], []byte{0, 0, 0, 0})
	var a, b, c, d byte
	fmt.Sscanf(s, "%d.%d.%d.%d", &a, &b, &c, &d)
	q = [4]byte{a, b, c, d}
	return q
}

func modeIdx(log []string) []int {
	var idx []int
	for i, op := range log {
		if op == "put config_map 0" {
			idx = append(idx, i)
		}
	}
	return idx
}

var testLease = time.Now().Add(24 * time.Hour)

func newOrderAgent(f *fakeMaps) *Agent { return &Agent{mapSrc: f.src} }

// observe -> enforce: the mode flips to enforce only after every set is fully
// populated and stale entries are gone, and nothing is written afterwards.
func TestApplyConfigEnforceModeWrittenLast(t *testing.T) {
	f := newFakeMaps()
	f.get("config_map").data[uint32(0)] = uint32(0)
	f.get("blocked_v4").data[ip4("9.9.9.9")] = uint8(1)
	a := newOrderAgent(f)
	var atMode map[string]bool
	f.after = func(op string) {
		if op == "put config_map 0" {
			atMode = map[string]bool{
				"new":   f.get("blocked_v4").has(ip4("1.1.1.1")),
				"stale": f.get("blocked_v4").has(ip4("9.9.9.9")),
			}
		}
	}
	gatesAt := -1
	cfg := models.EBPFFastPathConfig{Mode: "enforce", EnforceUntil: &testLease, BlockedIPv4: []string{"1.1.1.1"}}
	err := a.applyConfigWith(cfg, func(models.EBPFFastPathConfig) error { gatesAt = len(f.log); return nil })
	if err != nil {
		t.Fatal(err)
	}
	idx := modeIdx(f.log)
	if len(idx) != 1 || idx[0] != len(f.log)-1 {
		t.Fatalf("enforce mode must be the single, final map write; log=%v", f.log)
	}
	if gatesAt > idx[0] {
		t.Fatalf("gates ran after the enforce flip (gatesAt=%d mode=%d)", gatesAt, idx[0])
	}
	if !atMode["new"] || atMode["stale"] {
		t.Fatalf("sets not final when enforce turned on: %v", atMode)
	}
	if got := f.get("config_map").data[uint32(0)]; got != uint32(1) {
		t.Fatalf("mode = %v, want 1", got)
	}
}

// enforce -> observe: observe is written before any set is touched.
func TestApplyConfigObserveModeWrittenFirst(t *testing.T) {
	f := newFakeMaps()
	f.get("config_map").data[uint32(0)] = uint32(1)
	f.get("blocked_v4").data[ip4("9.9.9.9")] = uint8(1)
	a := newOrderAgent(f)
	cfg := models.EBPFFastPathConfig{Mode: "observe", BlockedIPv4: []string{"1.1.1.1"}}
	if err := a.applyConfigWith(cfg, func(models.EBPFFastPathConfig) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(f.log) == 0 || f.log[0] != "put config_map 0" {
		t.Fatalf("observe mode must be the first map write; log=%v", f.log)
	}
	if n := len(modeIdx(f.log)); n != 1 {
		t.Fatalf("mode written %d times, want once; log=%v", n, f.log)
	}
}

// A failure while applying sets must leave an observing node observing.
func TestApplyConfigFailureDoesNotEnableEnforce(t *testing.T) {
	f := newFakeMaps()
	f.get("config_map").data[uint32(0)] = uint32(0)
	a := newOrderAgent(f)
	cfg := models.EBPFFastPathConfig{Mode: "enforce", EnforceUntil: &testLease}
	err := a.applyConfigWith(cfg, func(models.EBPFFastPathConfig) error { return errors.New("boom") })
	if err == nil {
		t.Fatal("expected error")
	}
	if got := f.get("config_map").data[uint32(0)]; got != uint32(0) {
		t.Fatalf("mode = %v after failed apply, want observe(0)", got)
	}
}

// In-place update while enforcing: an entry present before and after is never
// absent in between, and additions land before removals.
func TestApplyConfigInPlaceUpdateAddBeforeRemove(t *testing.T) {
	f := newFakeMaps()
	f.get("config_map").data[uint32(0)] = uint32(1)
	bv4 := f.get("blocked_v4")
	bv4.data[ip4("1.1.1.1")] = uint8(1)
	bv4.data[ip4("2.2.2.2")] = uint8(1)
	a := newOrderAgent(f)
	f.after = func(op string) {
		if !bv4.has(ip4("2.2.2.2")) {
			t.Errorf("still-wanted 2.2.2.2 missing after %q", op)
		}
	}
	cfg := models.EBPFFastPathConfig{Mode: "enforce", EnforceUntil: &testLease, BlockedIPv4: []string{"2.2.2.2", "3.3.3.3"}}
	if err := a.applyConfigWith(cfg, func(models.EBPFFastPathConfig) error { return nil }); err != nil {
		t.Fatal(err)
	}
	add, del := -1, -1
	for i, op := range f.log {
		switch op {
		case fmt.Sprintf("put blocked_v4 %v", ip4("3.3.3.3")):
			add = i
		case fmt.Sprintf("del blocked_v4 %v", ip4("1.1.1.1")):
			del = i
		}
	}
	if add < 0 || del < 0 || add > del {
		t.Fatalf("want add(3.3.3.3) before remove(1.1.1.1), got add=%d del=%d log=%v", add, del, f.log)
	}
	if bv4.has(ip4("1.1.1.1")) || !bv4.has(ip4("3.3.3.3")) {
		t.Fatalf("final set wrong: %v", bv4.data)
	}
}

// LPM/CIDR sets go through the same path: a kept CIDR is never removed.
func TestApplyConfigCIDRKeepsWantedEntries(t *testing.T) {
	f := newFakeMaps()
	a := newOrderAgent(f)
	k4, _, _, _ := cidrTrieKey("10.0.0.0/8", 2)
	stale, _, _, _ := cidrTrieKey("172.16.0.0/12", 2)
	m := f.get("blocked_cidr_v4")
	m.data[k4] = uint8(1)
	m.data[stale] = uint8(1)
	f.get("blocked_cidr_v6")
	f.after = func(op string) {
		if !m.has(k4) {
			t.Errorf("still-wanted 10.0.0.0/8 missing after %q", op)
		}
	}
	cfg := models.EBPFFastPathConfig{Mode: "enforce", EnforceUntil: &testLease, BlockedCIDRs: []models.EBPFCIDRRule{{CIDR: "10.0.0.0/8", Direction: "egress"}}}
	if err := a.applyConfigWith(cfg, func(models.EBPFFastPathConfig) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if m.has(stale) || !m.has(k4) {
		t.Fatalf("final cidr set wrong: %v", m.data)
	}
}

// A set at max_entries cannot hold old and new together: stale keys are
// dropped and the write retried instead of failing the whole apply.
func TestSyncMapFullMapFallsBackToDropStale(t *testing.T) {
	f := newFakeMaps()
	m := f.get("blocked_v4")
	m.cap = 2
	m.data[ip4("1.1.1.1")] = uint8(1)
	m.data[ip4("2.2.2.2")] = uint8(1)
	err := syncMap[[4]byte, uint8](m, []entry[[4]byte, uint8]{{ip4("3.3.3.3"), 1}, {ip4("4.4.4.4"), 1}})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.data) != 2 || !m.has(ip4("3.3.3.3")) || !m.has(ip4("4.4.4.4")) {
		t.Fatalf("final set wrong: %v", m.data)
	}
}
