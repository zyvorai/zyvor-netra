// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package dropreason names the raw SKB_DROP_REASON_* values netra_kfree_skb
// (bpf/netra_tc.c) captures from the kernel's kfree_skb raw tracepoint.
//
// The enum is not a stable kernel ABI: its numbering differs between releases,
// so there is deliberately no built-in table. Names come from the running
// kernel (the tracepoint's format file, else BTF); a value that kernel cannot
// name is reported by number.
package dropreason

import (
	"fmt"
	"strings"

	"github.com/cilium/ebpf/btf"

	"github.com/zyvorai/netra/internal/tpformat"
)

// Table maps one kernel's drop reason values to names. The zero value and nil
// are usable and name every reason by number.
type Table struct{ names map[int]string }

// Load reads the running kernel's table. Call it on the node that captured the
// values, never on the controller.
func Load() (*Table, error) {
	f, ferr := tpformat.Read("skb", "kfree_skb")
	if ferr == nil {
		if t := FromFormat(f); t != nil {
			return t, nil
		}
	}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, fmt.Errorf("drop reason names: no kfree_skb format table (%v) and no kernel BTF: %w", ferr, err)
	}
	var e *btf.Enum
	if err := spec.TypeByName("skb_drop_reason", &e); err != nil {
		return nil, fmt.Errorf("drop reason names: %w", err)
	}
	names := make(map[int]string, len(e.Values))
	for _, v := range e.Values {
		names[int(v.Value)] = label(strings.TrimPrefix(v.Name, "SKB_DROP_REASON_"))
	}
	return &Table{names: names}, nil
}

// FromFormat takes the table from a parsed kfree_skb format, or returns nil
// when the format gives none.
func FromFormat(f *tpformat.Format) *Table {
	sym := f.Symbols("reason")
	if sym == nil {
		return nil
	}
	names := make(map[int]string, len(sym))
	for v, n := range sym {
		names[v] = label(n)
	}
	return &Table{names: names}
}

// label turns NO_SOCKET into no-socket.
func label(s string) string { return strings.ReplaceAll(strings.ToLower(s), "_", "-") }

// Name returns the kernel's name for reason, e.g. "no-socket", or "reason #<n>".
func (t *Table) Name(reason uint32) string {
	if t != nil {
		if n, ok := t.names[int(reason)]; ok {
			return n
		}
	}
	return Number(reason)
}

// Number is the label for a value whose kernel is not known.
func Number(reason uint32) string { return fmt.Sprintf("reason #%d", reason) }
