// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package ha

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"time"
)

// DefaultDrainTimeout is how long Demote lets in-flight requests finish after
// cancelling them, and again after closing hijacked connections.
const DefaultDrainTimeout = 5 * time.Second

// Gate keeps follower replicas alive without allowing them to serve mutable API
// traffic. Kubernetes readiness targets /readyz, so only the elected leader is
// selected by the Service.
type Gate struct {
	mu       sync.Mutex
	leader   bool
	identity string
	handler  http.Handler
	version  string
	drain    time.Duration
	flights  map[*flight]struct{}
}

// flight is one request the leader is serving.
type flight struct {
	cancel context.CancelFunc
	done   chan struct{}
	conn   net.Conn // set when the handler hijacked the connection (websocket)
	// demoted is set once Demote has gone looking for connections to close; a
	// connection hijacked after that is closed on the spot.
	demoted bool
}

func NewGate(identity, version string) *Gate {
	return &Gate{identity: identity, version: version, drain: DefaultDrainTimeout, flights: map[*flight]struct{}{}}
}

// SetDrainTimeout sets how long Demote waits for requests to end.
func (g *Gate) SetDrainTimeout(d time.Duration) {
	g.mu.Lock()
	g.drain = d
	g.mu.Unlock()
}

func (g *Gate) Promote(h http.Handler) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.handler = h
	g.leader = true
}

// Demote stops new requests, then ends the in-flight ones so the caller can
// close the persistent store and release locks. A shell, a log follow or an
// agent's capture stream can run for hours, so waiting for them would hold the
// lock and stall failover: requests get their context cancelled first, and any
// that still run (a hijacked websocket blocked on its own connection) have the
// connection closed. It reports whether every request ended; a handler that
// ignores both is abandoned after the timeout rather than waited on forever.
func (g *Gate) Demote() (drained bool) {
	g.mu.Lock()
	g.leader = false
	g.handler = nil
	d := g.drain
	live := make([]*flight, 0, len(g.flights))
	for f := range g.flights {
		live = append(live, f)
		f.cancel()
	}
	g.mu.Unlock()

	if waitAll(live, d) {
		return true
	}
	g.mu.Lock()
	for _, f := range live {
		f.demoted = true
		if f.conn != nil {
			_ = f.conn.Close()
		}
	}
	g.mu.Unlock()
	return waitAll(live, d)
}

func waitAll(fs []*flight, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	for _, f := range fs {
		select {
		case <-f.done:
		case <-t.C:
			return false
		}
	}
	return true
}

func (g *Gate) IsLeader() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.leader
}

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/livez", "/healthz":
		g.mu.Lock()
		leader := g.leader
		g.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "leader": leader, "identity": g.identity, "version": g.version})
		return
	case "/readyz":
		g.mu.Lock()
		leader := g.leader
		g.mu.Unlock()
		if !leader {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "leader": false, "identity": g.identity})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "leader": true, "identity": g.identity})
		return
	}

	g.mu.Lock()
	if !g.leader || g.handler == nil {
		g.mu.Unlock()
		w.Header().Set("Retry-After", "2")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "netra controller is a standby replica; retry against the elected leader", "leader": false})
		return
	}
	h := g.handler
	ctx, cancel := context.WithCancel(r.Context())
	f := &flight{cancel: cancel, done: make(chan struct{})}
	g.flights[f] = struct{}{}
	g.mu.Unlock()
	defer func() {
		cancel()
		g.mu.Lock()
		delete(g.flights, f)
		g.mu.Unlock()
		close(f.done)
	}()
	h.ServeHTTP(&flightWriter{ResponseWriter: w, g: g, f: f}, r.WithContext(ctx))
}

// flightWriter lets the handler keep streaming (Flush) and upgrading to a
// websocket (Hijack) while the gate learns which connection to close.
type flightWriter struct {
	http.ResponseWriter
	g *Gate
	f *flight
}

func (w *flightWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *flightWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *flightWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	c, rw, err := hj.Hijack()
	if err == nil {
		w.g.mu.Lock()
		w.f.conn = c
		demoted := w.f.demoted
		w.g.mu.Unlock()
		if demoted {
			_ = c.Close()
		}
	}
	return c, rw, err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
