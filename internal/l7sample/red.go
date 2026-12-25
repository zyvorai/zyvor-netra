// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package l7sample

import (
	"bytes"
	"encoding/binary"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Per-service RED (rate, errors, duration) over a sliding window, built from the
// same samples as Counters. No payload byte is kept: a cell is counts and a
// latency histogram, and the pairing table holds addresses, ports and a time.
const (
	redBucket     = 10 * time.Second
	redBuckets    = 30 // a five minute window
	maxRedKeys    = 256
	maxRedPending = 4096
	maxRedFlows   = 8192
	redPairExpiry = 10 * time.Second
)

// LatencyBoundsUS are the upper bounds, in microseconds, of the latency
// histogram. One more bucket holds everything slower.
var LatencyBoundsUS = [...]uint64{500, 1000, 2000, 5000, 10000, 20000, 50000, 100000, 200000, 500000, 1000000, 2000000, 5000000, 10000000}

// REDKey identifies one service as seen by one cgroup.
type REDKey struct {
	CgroupID uint64
	Proto    Protocol
	Port     uint16 // the configured service port
	Role     string
}

// REDCell is the counts of one key. All counts are of samples.
type REDCell struct {
	Requests     uint64
	Responses    uint64
	Errors       uint64
	ServerErrors uint64 // HTTP 5xx and non-OK gRPC, a subset of Errors
	Latency      [len(LatencyBoundsUS) + 1]uint64
}

// REDRow is one key with its counts over the window.
type REDRow struct {
	REDKey
	REDCell
}

type redConn struct {
	role           string
	client, server string
	cport, sport   uint16
}

type redPendingKey struct {
	redConn
	stream uint32
}

type redPending struct {
	ts     uint64
	cgroup uint64
}

type redSlot struct {
	epoch int64
	cells map[REDKey]*REDCell
}

// RED aggregates samples per service. Safe for concurrent use.
type RED struct {
	mu       sync.Mutex
	gap      uint64 // the sampler's per-flow rate limit, ns
	slots    [redBuckets]redSlot
	pending  map[redPendingKey]redPending
	lastResp map[redConn]uint64
	overflow uint64
	start    time.Time
	now      func() time.Time
}

// NewRED returns an empty aggregator. gap is the sampler's MinGap: it decides
// when a request and the next sampled response can be paired.
func NewRED(gap time.Duration) *RED {
	if gap < 0 {
		gap = 0
	}
	return &RED{gap: uint64(gap), pending: map[redPendingKey]redPending{}, lastResp: map[redConn]uint64{}, start: time.Now(), now: time.Now}
}

// Observe counts one sample that a parser classified as o (ok false when none
// did).
//
// Latency pairing: a request is armed for pairing only when no response of the
// same connection was sampled within the last gap, so that the first response
// segment after the request cannot have been rate-limited away. A second request
// before any response makes the pair ambiguous and drops it. HTTP/2 pairs by
// stream id. Pipelined requests whose predecessor was not sampled can still be
// mispaired.
func (r *RED) Observe(s Sample, o Obs, ok bool) {
	role := RoleOf(s)
	port, cport := s.DstPort, s.SrcPort
	server, client := s.Dst, s.Src
	if !s.ToServer {
		port, cport = s.SrcPort, s.DstPort
		server, client = s.Src, s.Dst
	}
	conn := redConn{role: role, client: string(client), server: string(server), cport: cport, sport: port}
	pk := redPendingKey{redConn: conn}
	if ok && s.Proto == ProtoHTTP2 {
		pk.stream = h2Stream(s.Data)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if !s.ToServer {
		if len(r.lastResp) >= maxRedFlows {
			clear(r.lastResp)
			// Without the history a pair can no longer be trusted.
			clear(r.pending)
		}
		r.lastResp[conn] = s.TSNS
	}
	if !ok {
		if !s.ToServer && s.Proto != ProtoHTTP2 {
			delete(r.pending, pk)
		}
		return
	}
	// A connection preface is not a request, and an HPACK block that could not be
	// decoded on the way back has no known outcome.
	if o.Op == "connection" || (o.Kind == KindResponse && o.Op == "undecodable_headers") {
		return
	}

	switch {
	case o.Kind == KindRequest && s.ToServer:
		c := r.cell(REDKey{s.CgroupID, s.Proto, port, role})
		if c != nil {
			c.Requests++
		}
		if _, dup := r.pending[pk]; dup {
			delete(r.pending, pk)
			return
		}
		if last, seen := r.lastResp[conn]; seen && s.TSNS < last+r.gap {
			return
		}
		if len(r.pending) >= maxRedPending {
			for k, p := range r.pending {
				if s.TSNS > p.ts+uint64(redPairExpiry) {
					delete(r.pending, k)
				}
			}
			if len(r.pending) >= maxRedPending {
				return
			}
		}
		r.pending[pk] = redPending{ts: s.TSNS, cgroup: s.CgroupID}
	case o.Kind == KindResponse && !s.ToServer:
		cgroup := s.CgroupID
		p, paired := r.pending[pk]
		if paired {
			delete(r.pending, pk)
			paired = s.TSNS >= p.ts && s.TSNS-p.ts <= uint64(redPairExpiry)
			// The request's cgroup is the one its counts went to.
			cgroup = p.cgroup
		}
		c := r.cell(REDKey{cgroup, s.Proto, port, role})
		if c == nil {
			return
		}
		c.Responses++
		if o.Status == StatusError {
			c.Errors++
			if serverError(o.Code) {
				c.ServerErrors++
			}
		}
		if paired {
			c.Latency[latencyBucket((s.TSNS-p.ts)/1000)]++
		}
	}
}

// h2Stream returns the stream id of the first HEADERS frame in a sampled HTTP/2
// fragment, or 0. It only pairs a response with its request; it is never a label.
func h2Stream(d []byte) uint32 {
	d = bytes.TrimPrefix(d, []byte(h2Preface))
	for len(d) >= 9 {
		if d[3] == 0x1 {
			return binary.BigEndian.Uint32(d[5:9]) & 0x7fffffff
		}
		n := 9 + (int(d[0])<<16 | int(d[1])<<8 | int(d[2]))
		if n > len(d) {
			break
		}
		d = d[n:]
	}
	return 0
}

func serverError(code string) bool {
	if len(code) == 3 && code[0] == '5' {
		_, err := strconv.Atoi(code)
		return err == nil
	}
	return len(code) > 5 && code[:5] == "grpc_" && code != "grpc_0"
}

func latencyBucket(us uint64) int {
	return sort.Search(len(LatencyBoundsUS), func(i int) bool { return us <= LatencyBoundsUS[i] })
}

// cell returns the current bucket's cell for k, or nil when the bucket is full.
func (r *RED) cell(k REDKey) *REDCell {
	epoch := r.now().UnixNano() / int64(redBucket)
	sl := &r.slots[epoch%redBuckets]
	if sl.epoch != epoch || sl.cells == nil {
		sl.epoch, sl.cells = epoch, map[REDKey]*REDCell{}
	}
	c := sl.cells[k]
	if c == nil {
		if len(sl.cells) >= maxRedKeys {
			r.overflow++
			return nil
		}
		c = &REDCell{}
		sl.cells[k] = c
	}
	return c
}

// Snapshot returns the counts of the last window, the length of that window
// (shorter just after start) and how many samples found the tables full.
func (r *RED) Snapshot() (rows []REDRow, window time.Duration, overflow uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	epoch := now.UnixNano() / int64(redBucket)
	sum := map[REDKey]*REDCell{}
	for i := range r.slots {
		sl := &r.slots[i]
		if sl.cells == nil || epoch-sl.epoch >= redBuckets || sl.epoch > epoch {
			continue
		}
		for k, c := range sl.cells {
			t := sum[k]
			if t == nil {
				t = &REDCell{}
				sum[k] = t
			}
			t.Requests += c.Requests
			t.Responses += c.Responses
			t.Errors += c.Errors
			t.ServerErrors += c.ServerErrors
			for j, n := range c.Latency {
				t.Latency[j] += n
			}
		}
	}
	for k, c := range sum {
		rows = append(rows, REDRow{k, *c})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Requests != rows[j].Requests {
			return rows[i].Requests > rows[j].Requests
		}
		a, b := rows[i].REDKey, rows[j].REDKey
		if a.CgroupID != b.CgroupID {
			return a.CgroupID < b.CgroupID
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Role < b.Role
	})
	// The window covers the full buckets plus the part of the current one.
	window = time.Duration(redBuckets-1)*redBucket + time.Duration(now.UnixNano()%int64(redBucket))
	if up := now.Sub(r.start); up < window {
		window = up
	}
	if window < time.Second {
		window = time.Second
	}
	return rows, window, r.overflow
}
