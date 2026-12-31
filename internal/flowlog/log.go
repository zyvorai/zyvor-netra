// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package flowlog keeps a bounded, in-memory history of observed flows.
// Records are counter deltas (pod, peer, port, protocol, bytes, drops).
// No payloads, no argv, no destination labels for Prometheus.
package flowlog

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

const (
	// DefaultRetain is how long flow deltas stay on disk and in memory.
	DefaultRetain = 7 * 24 * time.Hour
	DefaultMax    = 100000
)

// Record is one observed delta, not a cumulative counter and not a packet.
type Record struct {
	ObservedAt   time.Time `json:"observedAt"`
	Node         string    `json:"node,omitempty"`
	Namespace    string    `json:"namespace,omitempty"`
	Pod          string    `json:"pod,omitempty"`
	WorkloadKind string    `json:"workloadKind,omitempty"`
	WorkloadName string    `json:"workloadName,omitempty"`
	Peer         string    `json:"peer"`
	Port         uint16    `json:"port"`
	Protocol     string    `json:"protocol,omitempty"`
	Direction    string    `json:"direction,omitempty"`
	AppProtocol  string    `json:"appProtocol,omitempty"`
	Packets      uint64    `json:"packets,omitempty"`
	Bytes        uint64    `json:"bytes,omitempty"`
	Blocked      uint64    `json:"blocked,omitempty"`
	Retrans      uint64    `json:"retransmissions,omitempty"`
	RTOs         uint64    `json:"rtos,omitempty"`
	SRTTUS       uint64    `json:"srttUs,omitempty"`
	PID          uint32    `json:"pid,omitempty"`
	Comm         string    `json:"comm,omitempty"`
	// DNSName / TLSSNI are best-effort joins from the same agent report
	// (DNS events and TLS SNI stats). Empty when the report had no name for
	// that peer — never invented. Enables historical deny-preview for dns/sni.
	DNSName string `json:"dnsName,omitempty"`
	TLSSNI  string `json:"tlsSni,omitempty"`
}

// Query filters history. Zero time means no bound on that side.
type Query struct {
	Since, Until time.Time
	Node         string
	Namespace    string
	Pod          string
	Peer         string
	Protocol     string
	AppProtocol  string
	// Port, when non-zero, keeps only flows to that port. It is part of the
	// query so the row limit applies after it, not before.
	Port  uint16
	Limit int
}

// Result is GET /api/v1/flows/history.
type Result struct {
	Records     []Record `json:"records"`
	Matched     int      `json:"matched"`
	Truncated   bool     `json:"truncated,omitempty"`
	Limitations []string `json:"limitations"`
}

// Limitations is the honest contract for the default JSON sidecar backend.
func Limitations() []string {
	return []string{
		"Flow deltas are kept for 7 days, capped at 100000 records, in a sidecar file next to the controller state. Not a column store. The first sample after a restart is a new baseline.",
		"The first report from a node is a baseline and is not emitted, so rates start on the second report.",
		"App protocol on a flow is a well-known-port hint, not a payload decode. Always-on L7 does not decode HTTP/2 or HTTP/3; cleartext HTTP/1 status counts only when the status line starts the packet. Opt-in NETRA_L7_SAMPLE classifies HTTP/2 and gRPC from first bytes (see l7-sampling.md).",
		"Process comm and pid are copied from TCP health when the peer and port match. No argv or cmdline.",
		"No packet payloads. Kernel kfree_skb drops stay reason counts. Application journal is not collected.",
	}
}

// SQLiteLimitations is the contract when NETRA_FLOW_BACKEND=sqlite.
func SQLiteLimitations(retain time.Duration, max int, maxBytes int64) []string {
	days := int(retain / (24 * time.Hour))
	if days < 1 {
		days = 1
	}
	msg := "Flow deltas are kept in a local SQLite file next to the controller state (indexed, incremental writes). Not a shared column-store warehouse. The first sample after a restart is a new baseline."
	budget := "Retention is " + strconv.Itoa(days) + " day(s), capped at " + strconv.Itoa(max) + " records"
	if maxBytes > 0 {
		budget += " and " + strconv.FormatInt(maxBytes, 10) + " bytes"
	}
	budget += "."
	return []string{
		msg,
		budget,
		"The first report from a node is a baseline and is not emitted, so rates start on the second report.",
		"App protocol on a flow is a well-known-port hint, not a payload decode. Always-on L7 does not decode HTTP/2 or HTTP/3; cleartext HTTP/1 status counts only when the status line starts the packet. Opt-in NETRA_L7_SAMPLE classifies HTTP/2 and gRPC from first bytes (see l7-sampling.md).",
		"Process comm and pid are copied from TCP health when the peer and port match. No argv or cmdline.",
		"DNS qname and TLS SNI are best-effort joins from the same agent report when present; empty means unobserved, never invented.",
		"No packet payloads. Kernel kfree_skb drops stay reason counts. Application journal is not collected.",
	}
}

type prevStat struct {
	packets, bytes, blocked uint64
}

type prevTCP struct {
	retrans, rtos uint64
}

// Log is safe for concurrent ingest and query.
// When backend is set (SQLite), records are written there and not kept in the
// in-memory ring; Query and Len delegate to the backend. JSON mode keeps the
// ring and writes a sidecar via Save/SaveDebounced.
type Log struct {
	mu       sync.Mutex
	retain   time.Duration
	max      int
	recs     []Record
	prev     map[string]prevStat  // per connection (connKey)
	prevTCP  map[string]prevTCP   // per flow (flowKey)
	cutoff   map[string]uint64    // node -> most packets a row left out of its last report can have had
	started  map[string]time.Time // node -> when its agent started
	dirty    bool
	gen      uint64
	lastSave time.Time
	saveMu   sync.Mutex
	backend  Backend
	exporter Exporter
}

func New() *Log { return NewLimited(DefaultRetain, DefaultMax) }

func NewLimited(retain time.Duration, max int) *Log {
	if retain <= 0 {
		retain = DefaultRetain
	}
	if max <= 0 {
		max = DefaultMax
	}
	l := &Log{retain: retain, max: max}
	l.resetBaselinesLocked()
	return l
}

// NewWithBackend returns a Log that persists deltas through b.
// Ingest still owns the baseline map in process memory.
func NewWithBackend(b Backend, retain time.Duration, max int) *Log {
	l := NewLimited(retain, max)
	l.backend = b
	return l
}

// Close closes the optional backend. Safe on a nil Log.
func (l *Log) Close() error {
	if l == nil || l.backend == nil {
		return nil
	}
	return l.backend.Close()
}

func (l *Log) Len() int {
	if l == nil {
		return 0
	}
	if l.backend != nil {
		return l.backend.Len()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.recs)
}

// Retain returns the configured retention window.
func (l *Log) Retain() time.Duration {
	if l == nil || l.retain <= 0 {
		return DefaultRetain
	}
	return l.retain
}

func (l *Log) resetBaselinesLocked() {
	l.prev, l.prevTCP, l.cutoff = map[string]prevStat{}, map[string]prevTCP{}, map[string]uint64{}
}

// Ingest turns one agent report into deltas, one record per flow. A report
// has one row per connection, each with its own counters, so each connection
// is diffed on its own and the deltas are summed. The first report from a node
// is only a baseline. A connection that appears later counts in full. If the
// previous report was cut at the cap the connection may be an old one that was
// left out, which had at most as many packets as the smallest row listed, so
// it counts only when it has more than that: the excess over the real delta is
// then at most that many packets, once.
func (l *Log) Ingest(now time.Time, r models.AgentReport) {
	if l == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	tcp := indexTCP(r.TCPHealth)
	comms := indexComm(r.ProcessMeta)
	dnsByPeer := indexDNSNames(r.Events)
	sniByWorkload := indexSNI(r.TLSMetadata)

	l.mu.Lock()
	if l.backend == nil {
		l.pruneLocked(now)
	}
	var batch []Record
	useBackend := l.backend != nil
	exporter := l.exporter
	cutoff, reported := l.cutoff[r.Node]
	l.cutoff[r.Node] = reportCutoff(r.Stats)
	// A restarted agent sums its flows afresh, so a row can come back smaller
	// although nothing was counted anew.
	was, known := l.started[r.Node]
	restarted := known && !was.Equal(r.AgentStartedAt)
	if l.started == nil {
		l.started = map[string]time.Time{}
	}
	l.started[r.Node] = r.AgentStartedAt
	var flows []Record
	index := map[string]int{}
	for _, st := range r.Stats {
		peer, _ := st.Peer()
		if peer == "" {
			continue
		}
		key := flowKey(r.Node, st)
		ck := connKey(key, st)
		old, seen := l.prev[ck]
		l.prev[ck] = prevStat{packets: st.Packets, bytes: st.Bytes, blocked: st.Blocked}
		i, listed := index[key]
		if !listed {
			i = len(flows)
			index[key] = i
			flows = append(flows, Record{
				ObservedAt:   now,
				Node:         r.Node,
				Namespace:    st.Namespace,
				Pod:          st.Pod,
				WorkloadKind: st.WorkloadKind,
				WorkloadName: st.WorkloadName,
				Peer:         peer,
				Port:         st.Port,
				Protocol:     strings.ToLower(st.Protocol),
				Direction:    st.Direction,
				AppProtocol:  Class(st.Port, st.Protocol),
			})
			// TCP health is joined by peer and port, so it is diffed once per
			// flow, not once per connection. Without a row this report the last
			// counters are kept, so a rejoin does not emit the cumulative value.
			// TCP health is keyed by the remote end; join it to one direction
			// only, so a retransmission is not counted twice.
			if join, ok := tcp[peer+"|"+strconv.Itoa(int(st.Port))]; ok && st.Direction != "ingress" {
				rec := &flows[i]
				rec.SRTTUS = join.srtt
				if was, had := l.prevTCP[key]; had {
					rec.Retrans = delta(join.retrans, was.retrans)
					rec.RTOs = delta(join.rtos, was.rtos)
				}
				l.prevTCP[key] = prevTCP{join.retrans, join.rtos}
				if !join.stale && join.pid != 0 {
					rec.PID = uint32(join.pid)
					rec.Comm = join.comm
				}
			}
		}
		if restarted && seen && st.Packets < old.packets {
			continue
		}
		if seen || (reported && st.Packets > cutoff) {
			flows[i].Packets += delta(st.Packets, old.packets)
			flows[i].Bytes += delta(st.Bytes, old.bytes)
			flows[i].Blocked += delta(st.Blocked, old.blocked)
		}
	}
	for _, rec := range flows {
		if rec.Packets == 0 && rec.Bytes == 0 && rec.Blocked == 0 && rec.Retrans == 0 && rec.RTOs == 0 {
			continue
		}
		if rec.Comm == "" && rec.PID != 0 {
			rec.Comm = comms[rec.PID]
		}
		rec.DNSName = dnsByPeer[rec.Peer]
		rec.TLSSNI = sniByWorkload[rec.Namespace+"|"+rec.Pod]
		if rec.TLSSNI == "" {
			rec.TLSSNI = sniByWorkload["|"+rec.Pod]
		}
		if useBackend || exporter != nil {
			batch = append(batch, rec)
		}
		if useBackend {
			continue
		}
		l.recs = append(l.recs, rec)
		l.dirty = true
		l.gen++
	}
	if !useBackend {
		l.pruneLocked(now)
	}
	if len(l.prev) > l.max*2 {
		l.resetBaselinesLocked()
	}
	backend := l.backend
	l.mu.Unlock()
	if exporter != nil && len(batch) > 0 {
		exporter.Enqueue(batch)
	}
	if useBackend && len(batch) > 0 && backend != nil {
		_ = backend.Append(batch)
	}
}

func delta(cur, old uint64) uint64 {
	if cur < old {
		return cur
	}
	return cur - old
}

func flowKey(node string, st models.DestinationStat) string {
	peer, _ := st.Peer()
	return strings.Join([]string{
		node,
		st.Namespace,
		st.Pod,
		peer,
		strconv.Itoa(int(st.Port)),
		strings.ToLower(st.Protocol),
		st.Direction,
	}, "|")
}

// reportCutoff is 0 when the report listed every connection, otherwise the
// packet count of its smallest row (rows are the largest by packets).
func reportCutoff(stats []models.DestinationStat) uint64 {
	if len(stats) < models.ReportCapFlows {
		return 0
	}
	least := stats[0].Packets
	for _, st := range stats[1:] {
		least = min(least, st.Packets)
	}
	return least
}

// connKey tells apart the report rows that make up one flow.
func connKey(flow string, st models.DestinationStat) string {
	return strings.Join([]string{
		flow,
		strconv.FormatUint(st.CgroupID, 10),
		st.SourceIP,
		strconv.Itoa(int(st.SourcePort)),
		st.Hook,
	}, "|")
}

type tcpJoin struct {
	pid, retrans, rtos, srtt uint64
	comm                     string
	stale                    bool
}

func indexTCP(stats []models.TCPHealthStat) map[string]tcpJoin {
	out := make(map[string]tcpJoin, len(stats))
	for _, t := range stats {
		j := tcpJoin{
			pid: uint64(t.PID), comm: t.Comm, stale: t.OwnershipStale,
			retrans: t.Retransmissions, rtos: t.RTOs, srtt: t.SRTTUS,
		}
		if t.RemoteIP != "" {
			out[t.RemoteIP+"|"+strconv.Itoa(int(t.RemotePort))] = j
		}
	}
	return out
}

func indexComm(meta []models.ProcessMetaStat) map[uint32]string {
	out := make(map[uint32]string, len(meta))
	for _, m := range meta {
		if m.PID != 0 && m.Comm != "" {
			out[m.PID] = m.Comm
		}
	}
	return out
}

// indexDNSNames maps destination IP → most recent DNS qname from sampled events.
func indexDNSNames(events []models.FastPathEvent) map[string]string {
	out := make(map[string]string)
	for _, e := range events {
		if e.DNSQuery == "" || e.DestinationIP == "" {
			continue
		}
		out[e.DestinationIP] = e.DNSQuery
	}
	return out
}

// indexSNI maps "namespace|pod" → SNI from TLS metadata (first non-empty wins).
func indexSNI(tls []models.TLSMetadataStat) map[string]string {
	out := make(map[string]string, len(tls))
	for _, t := range tls {
		if t.SNI == "" {
			continue
		}
		key := t.Namespace + "|" + t.Pod
		if _, ok := out[key]; !ok {
			out[key] = t.SNI
		}
		if t.Pod != "" {
			loose := "|" + t.Pod
			if _, ok := out[loose]; !ok {
				out[loose] = t.SNI
			}
		}
	}
	return out
}

func (l *Log) pruneLocked(now time.Time) {
	cut := now.Add(-l.retain)
	i := 0
	for i < len(l.recs) && l.recs[i].ObservedAt.Before(cut) {
		i++
	}
	if i > 0 {
		l.recs = append([]Record(nil), l.recs[i:]...)
	}
	if len(l.recs) > l.max {
		l.recs = append([]Record(nil), l.recs[len(l.recs)-l.max:]...)
	}
}

// Query returns newest-first records that match.
func (l *Log) Query(q Query) Result {
	if l != nil && l.backend != nil {
		return l.backend.Query(q)
	}
	res := Result{Records: []Record{}, Limitations: Limitations()}
	if l == nil {
		return res
	}
	if q.Limit <= 0 {
		q.Limit = 200
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(time.Now().UTC())
	for i := len(l.recs) - 1; i >= 0; i-- {
		rec := l.recs[i]
		if !q.Since.IsZero() && rec.ObservedAt.Before(q.Since) {
			continue
		}
		if !q.Until.IsZero() && rec.ObservedAt.After(q.Until) {
			continue
		}
		if q.Node != "" && rec.Node != q.Node {
			continue
		}
		if q.Namespace != "" && rec.Namespace != q.Namespace {
			continue
		}
		if q.Pod != "" && rec.Pod != q.Pod {
			continue
		}
		if q.Peer != "" && rec.Peer != q.Peer {
			continue
		}
		if q.Protocol != "" && !strings.EqualFold(rec.Protocol, q.Protocol) {
			continue
		}
		if q.AppProtocol != "" && !strings.EqualFold(rec.AppProtocol, q.AppProtocol) {
			continue
		}
		if q.Port != 0 && rec.Port != q.Port {
			continue
		}
		res.Matched++
		if len(res.Records) < q.Limit {
			res.Records = append(res.Records, rec)
		} else {
			res.Truncated = true
		}
	}
	return res
}
