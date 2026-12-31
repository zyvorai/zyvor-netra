// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package observability

import (
	"sort"
	"strconv"

	"github.com/zyvorai/netra/internal/models"
)

func Topology(agents []models.AgentStatus, limit int) []models.NetworkEdge {
	if limit <= 0 {
		limit = 100
	}
	type key struct {
		node, ns, pod, kind, workload, dest, proto, dir string
		local                                           uint16
	}
	m := map[key]models.NetworkEdge{}
	for _, a := range agents {
		for _, st := range a.Stats {
			if st.Namespace == "" && st.Pod == "" {
				continue
			}
			dest, port := st.Peer()
			if port != 0 {
				dest += ":" + strconv.Itoa(int(port))
			}
			k := key{node: a.Node, ns: st.Namespace, pod: st.Pod, kind: st.WorkloadKind, workload: st.WorkloadName, dest: dest, proto: st.Protocol, dir: st.Direction}
			if st.Direction == "ingress" {
				k.local = st.Port
			}
			e := m[k]
			e.Node, e.Namespace, e.Pod, e.WorkloadKind, e.WorkloadName, e.Destination, e.Protocol = k.node, k.ns, k.pod, k.kind, k.workload, k.dest, k.proto
			e.Direction, e.LocalPort = k.dir, k.local
			e.Packets += st.Packets
			e.Bytes += st.Bytes
			e.Blocked += st.Blocked
			m[k] = e
		}
	}
	out := make([]models.NetworkEdge, 0, len(m))
	for _, e := range m {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Packets != b.Packets {
			return a.Packets > b.Packets
		}
		if a.Destination != b.Destination {
			return a.Destination < b.Destination
		}
		// Edges tied on packets and destination came from a map; break the tie
		// on the rest of the key so the list and its cut do not change per call.
		ka := [...]string{a.Node, a.Namespace, a.Pod, a.WorkloadKind, a.WorkloadName, a.Protocol}
		kb := [...]string{b.Node, b.Namespace, b.Pod, b.WorkloadKind, b.WorkloadName, b.Protocol}
		for n := range ka {
			if ka[n] != kb[n] {
				return ka[n] < kb[n]
			}
		}
		if a.Direction != b.Direction {
			return a.Direction < b.Direction
		}
		return a.LocalPort < b.LocalPort
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
