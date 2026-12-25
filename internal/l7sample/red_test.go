// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package l7sample

import (
	"net"
	"testing"
	"time"
)

var (
	redClient = net.ParseIP("10.0.0.1").To4()
	redServer = net.ParseIP("10.0.0.2").To4()
)

// served builds a server-side sample: requests arrive, responses leave.
func served(req bool, ts time.Duration, cport uint16) Sample {
	s := Sample{Proto: ProtoHTTP1, CgroupID: 7, TSNS: uint64(ts), ToServer: req, Egress: !req, Src: redClient, Dst: redServer, SrcPort: cport, DstPort: 80}
	if !req {
		s.Src, s.Dst, s.SrcPort, s.DstPort = redServer, redClient, 80, cport
	}
	return s
}

var (
	obsReq = Obs{Proto: ProtoHTTP1, Kind: KindRequest, Op: "GET"}
	obsOK  = Obs{Proto: ProtoHTTP1, Kind: KindResponse, Status: StatusOK, Code: "200"}
	obs503 = Obs{Proto: ProtoHTTP1, Kind: KindResponse, Status: StatusError, Code: "503"}
)

func paired(c REDCell) (n uint64) {
	for _, v := range c.Latency {
		n += v
	}
	return n
}

func TestREDCountsAndPairs(t *testing.T) {
	r := NewRED(100 * time.Millisecond)
	ms := time.Millisecond
	r.Observe(served(true, 1000*ms, 1), obsReq, true)
	r.Observe(served(false, 1003*ms, 1), obsOK, true)
	r.Observe(served(true, 2000*ms, 1), obsReq, true)
	r.Observe(served(false, 2040*ms, 1), obs503, true)
	rows, window, _ := r.Snapshot()
	if len(rows) != 1 || window < time.Second {
		t.Fatalf("rows = %+v window=%s", rows, window)
	}
	c := rows[0]
	if c.Port != 80 || c.Role != RoleServed || c.CgroupID != 7 || c.Requests != 2 || c.Responses != 2 || c.Errors != 1 || c.ServerErrors != 1 {
		t.Fatalf("row = %+v", c)
	}
	// 3ms falls in the 5ms bucket, 40ms in the 50ms bucket.
	if c.Latency[3] != 1 || c.Latency[6] != 1 || paired(c.REDCell) != 2 {
		t.Fatalf("latency = %v", c.Latency)
	}
}

func TestREDDoesNotPairWhenTheResponseMayHaveBeenRateLimited(t *testing.T) {
	r := NewRED(100 * time.Millisecond)
	ms := time.Millisecond
	r.Observe(served(false, 1000*ms, 1), obsOK, true)
	// 50ms after a sampled response: this request's answer may be suppressed, and
	// the next sampled response could belong to a later request.
	r.Observe(served(true, 1050*ms, 1), obsReq, true)
	r.Observe(served(false, 1900*ms, 1), obsOK, true)
	// Two requests with no response between them: ambiguous.
	r.Observe(served(true, 3000*ms, 2), obsReq, true)
	r.Observe(served(true, 3200*ms, 2), obsReq, true)
	r.Observe(served(false, 3300*ms, 2), obsOK, true)
	// An unclassifiable response segment consumes the pending request.
	r.Observe(served(true, 4000*ms, 3), obsReq, true)
	r.Observe(served(false, 4010*ms, 3), Obs{}, false)
	r.Observe(served(false, 4500*ms, 3), obsOK, true)
	rows, _, _ := r.Snapshot()
	if got := paired(rows[0].REDCell); got != 0 {
		t.Fatalf("%d pairs, want none: %+v", got, rows[0])
	}
}

func TestREDWindowExpiresAndTablesAreBounded(t *testing.T) {
	r := NewRED(0)
	now := time.Unix(1_000_000, 0)
	r.now = func() time.Time { return now }
	for i := 0; i < 20000; i++ {
		s := served(true, time.Duration(i), uint16(i))
		s.CgroupID = uint64(i)
		r.Observe(s, obsReq, true)
		s = served(false, time.Duration(i), uint16(i))
		r.Observe(s, Obs{}, false)
	}
	rows, _, overflow := r.Snapshot()
	if len(rows) > maxRedKeys || overflow == 0 || len(r.pending) > maxRedPending || len(r.lastResp) > maxRedFlows {
		t.Fatalf("rows=%d overflow=%d pending=%d flows=%d", len(rows), overflow, len(r.pending), len(r.lastResp))
	}
	now = now.Add(redBuckets * redBucket)
	if rows, _, _ := r.Snapshot(); len(rows) != 0 {
		t.Fatalf("expired window still reports %d rows", len(rows))
	}
}

func TestHTTP2PairsByStream(t *testing.T) {
	r := NewRED(0)
	at := func(req bool, ts time.Duration, stream uint32) {
		s := served(req, ts, 9)
		s.Proto = ProtoHTTP2
		o := Obs{Proto: ProtoHTTP2, Kind: KindResponse, Status: StatusOK, Code: "200"}
		s.Data = []byte{0, 0, 0, 1, 4, 0, 0, 0, byte(stream)}
		if req {
			o.Kind = KindRequest
		}
		r.Observe(s, o, true)
	}
	at(true, time.Millisecond, 1)
	at(true, 2*time.Millisecond, 3)
	at(false, 3*time.Millisecond, 3)
	at(false, 90*time.Millisecond, 1)
	rows, _, _ := r.Snapshot()
	c := rows[0]
	if c.Latency[1] != 1 || c.Latency[7] != 1 || paired(c.REDCell) != 2 {
		t.Fatalf("latency = %v", c.Latency)
	}
}
