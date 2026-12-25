// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import "github.com/cilium/ebpf"

// mapOps is the small slice of *ebpf.Map that config application uses. It
// exists so the order of map writes can be unit tested on any OS with a
// recording fake; production wraps the real maps.
type mapOps interface {
	Put(key, value any) error
	Delete(key any) error
	Iterate() mapIter
}

type mapIter interface {
	Next(keyOut, valueOut any) bool
	Err() error
}

type ebpfMap struct{ m *ebpf.Map }

func (e ebpfMap) Put(k, v any) error { return e.m.Put(k, v) }
func (e ebpfMap) Delete(k any) error { return e.m.Delete(k) }
func (e ebpfMap) Iterate() mapIter   { return e.m.Iterate() }

// setMap resolves a collection map by name; nil when unavailable.
func (a *Agent) setMap(name string) mapOps {
	if a.mapSrc != nil {
		return a.mapSrc(name)
	}
	if a.collection == nil || a.collection.Maps[name] == nil {
		return nil
	}
	return ebpfMap{a.collection.Maps[name]}
}

type entry[K comparable, V any] struct {
	k K
	v V
}

// syncMap makes m hold exactly want. Wanted entries are written first and
// stale ones removed afterwards, so a packet never sees a still-wanted key
// missing (the old clear-then-refill left every deny absent mid-update). If a
// write fails (e.g. the map is at max_entries and cannot hold old and new at
// once) the stale keys are dropped once and the write retried.
func syncMap[K comparable, V any](m mapOps, want []entry[K, V]) error {
	var k K
	var v V
	var old []K
	it := m.Iterate()
	for it.Next(&k, &v) {
		old = append(old, k)
	}
	if err := mapIterErr(it.Err()); err != nil {
		return err
	}
	keep := make(map[K]struct{}, len(want))
	for _, e := range want {
		keep[e.k] = struct{}{}
	}
	dropStale := func() {
		for _, o := range old {
			if _, ok := keep[o]; !ok {
				_ = m.Delete(o)
			}
		}
	}
	dropped := false
	for _, e := range want {
		err := m.Put(e.k, e.v)
		if err != nil && !dropped {
			dropStale()
			dropped = true
			err = m.Put(e.k, e.v)
		}
		if err != nil {
			return err
		}
	}
	if !dropped {
		dropStale()
	}
	return nil
}

// addEntries writes every wanted entry without removing anything.
func addEntries[K comparable, V any](m mapOps, want []entry[K, V]) error {
	for _, e := range want {
		if err := m.Put(e.k, e.v); err != nil {
			return err
		}
	}
	return nil
}

// addEntriesEvict is addEntries for generation-keyed sets: when a write
// fails (the map is at max_entries holding the previous generation's keys, so
// old and new cannot coexist) the keys that isStale reports are dropped once
// and the write retried. Without this a full map could never take a new
// generation and the shield config was stuck on the old one.
func addEntriesEvict[K comparable, V any](m mapOps, want []entry[K, V], isStale func(K) bool) error {
	evicted := false
	for _, e := range want {
		err := m.Put(e.k, e.v)
		if err != nil && !evicted {
			evicted = true
			var k K
			var v V
			var stale []K
			it := m.Iterate()
			for it.Next(&k, &v) {
				if isStale(k) {
					stale = append(stale, k)
				}
			}
			if ierr := mapIterErr(it.Err()); ierr != nil {
				return err
			}
			for _, o := range stale {
				_ = m.Delete(o)
			}
			err = m.Put(e.k, e.v)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// deleteUnwanted removes the keys of m that are not in keep, adding nothing.
func deleteUnwanted[K comparable](m mapOps, keep map[K]struct{}) error {
	var k K
	var v uint8
	var stale []K
	it := m.Iterate()
	for it.Next(&k, &v) {
		if _, ok := keep[k]; !ok {
			stale = append(stale, k)
		}
	}
	if err := mapIterErr(it.Err()); err != nil {
		return err
	}
	for _, o := range stale {
		_ = m.Delete(o)
	}
	return nil
}
