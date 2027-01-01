// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/zyvorai/netra/internal/flowlog"
	"github.com/zyvorai/netra/internal/models"
)

const (
	tetragonFlowWindow = 15 * time.Minute
	tetragonPeers      = 5
)

type tetragonPeer struct {
	Peer     string `json:"peer"`
	Port     uint16 `json:"port"`
	Protocol string `json:"protocol,omitempty"`
	Bytes    uint64 `json:"bytes"`
	Blocked  uint64 `json:"blocked,omitempty"`
	// SamePID: Netra attributed this flow to the event's process id.
	SamePID bool `json:"samePid,omitempty"`
}

type tetragonRow struct {
	Node string `json:"node"`
	models.TetragonEvent
	// NetraWorkload: Netra's own inventory knows this pod on this node.
	NetraWorkload bool           `json:"netraWorkload"`
	Flows         []tetragonPeer `json:"flows,omitempty"`
}

type tetragonNode struct {
	Node string `json:"node"`
	// The counts, without the events.
	models.TetragonSummary
}

type tetragonView struct {
	Reporting   int            `json:"nodesReporting"`
	Nodes       []tetragonNode `json:"nodes,omitempty"`
	Events      []tetragonRow  `json:"events"`
	Limitations []string       `json:"limitations"`
}

var tetragonLimitations = []string{
	"Read from the Tetragon JSON export on each node; Netra enforces nothing and configures nothing in Tetragon. Only as complete as Tetragon's own policies.",
	"Each node keeps its latest 200 events in memory; nothing is stored by the controller.",
	"Flows are the same pod's flow history of the last 15 minutes: co-occurrence, not proof that the event caused the traffic.",
	"Event fields come from a file and are not verified. Arguments, environment and working directory are never read.",
}

func buildTetragon(agents []models.AgentStatus, recs []flowlog.Record, namespace, pod, typ string) tetragonView {
	v := tetragonView{Events: []tetragonRow{}, Limitations: tetragonLimitations}
	type podKey struct{ node, ns, pod string }
	flows := map[podKey][]flowlog.Record{}
	for _, r := range recs {
		if r.Pod != "" {
			k := podKey{r.Node, r.Namespace, r.Pod}
			flows[k] = append(flows[k], r)
		}
	}
	for _, a := range agents {
		q := a.Tetragon
		if a.Stale || q == nil {
			continue
		}
		counts := *q
		counts.Events = nil
		v.Nodes = append(v.Nodes, tetragonNode{a.Node, counts})
		if !q.Attached {
			continue
		}
		v.Reporting++
		known := map[podKey]bool{}
		for _, w := range a.Workloads {
			known[podKey{a.Node, w.Namespace, w.Pod}] = true
		}
		for _, e := range q.Events {
			if (namespace != "" && e.Namespace != namespace) || (pod != "" && e.Pod != pod) || (typ != "" && e.Type != typ) {
				continue
			}
			k := podKey{a.Node, e.Namespace, e.Pod}
			v.Events = append(v.Events, tetragonRow{Node: a.Node, TetragonEvent: e, NetraWorkload: e.Pod != "" && known[k]})
		}
	}
	sort.SliceStable(v.Events, func(i, j int) bool { return v.Events[i].Time.After(v.Events[j].Time) })
	cache := map[podKey]map[tetragonPeer]*tetragonPeer{}
	for i := range v.Events {
		e := &v.Events[i]
		k := podKey{e.Node, e.Namespace, e.Pod}
		if e.Pod == "" || len(flows[k]) == 0 {
			continue
		}
		peers := cache[k]
		if peers == nil {
			peers = map[tetragonPeer]*tetragonPeer{}
			for _, r := range flows[k] {
				id := tetragonPeer{Peer: r.Peer, Port: r.Port, Protocol: r.Protocol}
				p := peers[id]
				if p == nil {
					c := id
					p = &c
					peers[id] = p
				}
				p.Bytes += r.Bytes
				p.Blocked += r.Blocked
			}
			cache[k] = peers
		}
		same := map[tetragonPeer]bool{}
		for _, r := range flows[k] {
			if e.PID != 0 && r.PID == e.PID {
				same[tetragonPeer{Peer: r.Peer, Port: r.Port, Protocol: r.Protocol}] = true
			}
		}
		list := make([]tetragonPeer, 0, len(peers))
		for id, p := range peers {
			c := *p
			c.SamePID = same[id]
			list = append(list, c)
		}
		sort.Slice(list, func(i, j int) bool {
			a, b := list[i], list[j]
			if a.SamePID != b.SamePID {
				return a.SamePID
			}
			if a.Bytes != b.Bytes {
				return a.Bytes > b.Bytes
			}
			return a.Peer+a.Protocol < b.Peer+b.Protocol
		})
		if len(list) > tetragonPeers {
			list = list[:tetragonPeers]
		}
		e.Flows = list
	}
	return v
}

// tetragonEvents serves GET /api/v1/tetragon/events?namespace=&pod=&type=&node=&limit=.
func (s *Server) tetragonEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	now := time.Now().UTC()
	agents := s.store.AgentStatuses(now, s.agentStaleAfter)
	if node := q.Get("node"); node != "" {
		kept := agents[:0:0]
		for _, a := range agents {
			if a.Node == node {
				kept = append(kept, a)
			}
		}
		agents = kept
	}
	var recs []flowlog.Record
	for _, a := range agents {
		if a.Tetragon != nil {
			recs = s.store.FlowQuery(flowlog.Query{Since: now.Add(-tetragonFlowWindow), Limit: flowlog.DefaultMax}).Records
			break
		}
	}
	v := buildTetragon(agents, recs, q.Get("namespace"), q.Get("pod"), q.Get("type"))
	v.Events = inScope(r, v.Events, func(e tetragonRow) string { return e.Namespace })
	// Per-node counts cover every namespace.
	if p, ok := principalFrom(r.Context()); ok && len(p.Namespaces) > 0 {
		v.Nodes = nil
	}
	limit := 100
	if n := queryInt(q, "limit", 100); n >= 1 && n <= 1000 {
		limit = int(n)
	}
	if len(v.Events) > limit {
		v.Events = v.Events[:limit]
	}
	if v.Events == nil {
		v.Events = []tetragonRow{}
	}
	writeJSON(w, http.StatusOK, v)
}

// writeTetragonMetrics adds node-summed counts. Labels are fixed strings: no
// event field ever becomes one.
func writeTetragonMetrics(w http.ResponseWriter, agents []models.AgentStatus) {
	var nodes, exec, exit, file, malformed, oversize, ignored uint64
	for _, a := range agents {
		if q := a.Tetragon; !a.Stale && q != nil && q.Attached {
			nodes++
			exec, exit, file = exec+q.Exec, exit+q.Exit, file+q.File
			malformed, oversize, ignored = malformed+q.Malformed, oversize+q.Oversize, ignored+q.Ignored
		}
	}
	if nodes == 0 {
		return
	}
	metricGauge(w, "netra_tetragon_nodes_reporting", "Fresh node agents reading a Tetragon export.", float64(nodes))
	fmt.Fprintf(w, "# HELP netra_tetragon_events Events ingested by type since each agent started.\n# TYPE netra_tetragon_events gauge\nnetra_tetragon_events{type=\"exec\"} %d\nnetra_tetragon_events{type=\"exit\"} %d\nnetra_tetragon_events{type=\"file\"} %d\n", exec, exit, file)
	fmt.Fprintf(w, "# HELP netra_tetragon_lines_rejected Export lines not ingested, by reason.\n# TYPE netra_tetragon_lines_rejected gauge\nnetra_tetragon_lines_rejected{reason=\"malformed\"} %d\nnetra_tetragon_lines_rejected{reason=\"oversize\"} %d\nnetra_tetragon_lines_rejected{reason=\"unsupported\"} %d\n", malformed, oversize, ignored)
}
