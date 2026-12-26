// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package ctstats reads the conntrack counters over ctnetlink, for kernels built
// without CONFIG_NF_CONNTRACK_PROCFS (Ubuntu 24.04 among them), which have no
// /proc/net/stat/nf_conntrack. It is what `conntrack -S` reads.
package ctstats

import (
	"encoding/binary"
	"errors"
	"os"
	"slices"
)

// Unknown is the name both collectors give the counters when /proc has none.
const Unknown = "conntrack statistics"

// loadedMarker exists only while nf_conntrack is loaded.
const loadedMarker = "/proc/sys/net/netfilter/nf_conntrack_count"

// Attribute types of enum ctattr_stats_cpu.
var attributes = map[uint16]string{9: "insert_failed", 10: "drop", 11: "early_drop"}

// parse adds one CPU's message (struct nfgenmsg, then attributes) to sums.
func parse(msg []byte, sums map[string]uint64) error {
	if len(msg) < 4 {
		return errors.New("short conntrack statistics message")
	}
	for b := msg[4:]; len(b) >= 4; {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			return errors.New("bad conntrack statistics attribute")
		}
		if name, ok := attributes[binary.NativeEndian.Uint16(b[2:])&0x3fff]; ok && n == 8 {
			sums[name] += uint64(binary.BigEndian.Uint32(b[4:]))
		}
		b = b[min((n+3)&^3, len(b)):]
	}
	return nil
}

// Fill supplies the counters /proc could not: names maps a ctnetlink counter to
// the key the caller stores it under. It returns unknown, without Unknown when
// the counters were read. Nothing is asked while conntrack is not loaded, so
// that a read-only check does not load it.
func Fill(unknown []string, counters map[string]uint64, names map[string]string) []string {
	return fill(unknown, counters, names, func() (map[string]uint64, error) {
		if _, err := os.Stat(loadedMarker); err != nil {
			return nil, err
		}
		return read()
	})
}

func fill(unknown []string, counters map[string]uint64, names map[string]string, read func() (map[string]uint64, error)) []string {
	i := slices.Index(unknown, Unknown)
	if i < 0 {
		return unknown
	}
	got, err := read()
	if err != nil {
		return unknown
	}
	for name, key := range names {
		if v, ok := got[name]; ok {
			counters[key] = v
		}
	}
	return slices.Delete(unknown, i, i+1)
}
