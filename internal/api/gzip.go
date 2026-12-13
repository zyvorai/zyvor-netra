// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"bufio"
	"compress/gzip"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// gzipMinBytes is the smallest body worth compressing: below it the gzip header
// costs about as much as it saves.
const gzipMinBytes = 1024

var gzipPool = sync.Pool{New: func() any { return gzip.NewWriter(nil) }}

// gzipJSON compresses a response when the client asks for it (Accept-Encoding:
// gzip) and the response is a GET that answers application/json with at least
// gzipMinBytes. The controller sent every body uncompressed, and a few reads
// (the full agent list on a busy cluster) are megabytes of repetitive JSON.
//
// It is deliberately narrow. Only JSON is compressed, so event streams, CSV,
// captures and websocket upgrades pass through untouched. Only GET is
// compressed: a POST reply can carry a one-time plan token next to text the
// caller chose, which is the shape a compression side channel needs. A handler
// that already set Content-Encoding is left alone. The wrapper keeps Flush and
// Hijack so streaming and the websocket upgrade still work behind it.
func gzipJSON(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !acceptsGzip(r.Header.Get("Accept-Encoding")) {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipResponse{ResponseWriter: w}
		defer gw.finish()
		next.ServeHTTP(gw, r)
	})
}

// acceptsGzip reports whether an Accept-Encoding value allows gzip (present and
// not q=0).
func acceptsGzip(h string) bool {
	for _, part := range strings.Split(h, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		if q, ok := strings.CutPrefix(strings.ReplaceAll(strings.ToLower(params), " ", ""), "q="); ok {
			if v, err := strconv.ParseFloat(q, 64); err == nil && v <= 0 {
				return false
			}
		}
		return true
	}
	return false
}

type gzipResponse struct {
	http.ResponseWriter
	status   int
	buf      []byte // body held back until it is clear whether to compress
	decided  bool
	gz       *gzip.Writer
	headSent bool
}

func (g *gzipResponse) WriteHeader(code int) {
	if g.status == 0 {
		g.status = code
	}
	// Informational headers (1xx) are not the final response.
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		g.ResponseWriter.WriteHeader(code)
		g.status = 0
	}
}

func (g *gzipResponse) compressible() bool {
	h := g.Header()
	if h.Get("Content-Encoding") != "" {
		return false
	}
	if g.status == http.StatusNoContent || g.status == http.StatusNotModified || g.status == http.StatusSwitchingProtocols {
		return false
	}
	ct, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	return strings.EqualFold(strings.TrimSpace(ct), "application/json")
}

// start commits the response head and, when compress is true, begins the gzip stream.
func (g *gzipResponse) start(compress bool) {
	g.decided = true
	if g.status == 0 {
		g.status = http.StatusOK
	}
	if g.compressible() {
		g.Header().Add("Vary", "Accept-Encoding")
	}
	if compress {
		h := g.Header()
		h.Set("Content-Encoding", "gzip")
		h.Del("Content-Length")
		gz := gzipPool.Get().(*gzip.Writer)
		gz.Reset(g.ResponseWriter)
		g.gz = gz
	}
	g.ResponseWriter.WriteHeader(g.status)
	g.headSent = true
}

func (g *gzipResponse) Write(p []byte) (int, error) {
	if g.decided {
		if g.gz != nil {
			return g.gz.Write(p)
		}
		return g.ResponseWriter.Write(p)
	}
	if !g.compressible() {
		g.start(false)
		return g.ResponseWriter.Write(p)
	}
	g.buf = append(g.buf, p...)
	if len(g.buf) < gzipMinBytes {
		return len(p), nil
	}
	g.start(true)
	if _, err := g.gz.Write(g.buf); err != nil {
		return 0, err
	}
	g.buf = nil
	return len(p), nil
}

// Flush commits whatever is pending (compressing it if it is large enough to
// have been compressed anyway) and flushes through to the client.
func (g *gzipResponse) Flush() {
	if !g.decided {
		g.start(g.compressible() && len(g.buf) >= gzipMinBytes)
		if len(g.buf) > 0 {
			g.writeThrough(g.buf)
			g.buf = nil
		}
	}
	if g.gz != nil {
		_ = g.gz.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *gzipResponse) writeThrough(p []byte) {
	if g.gz != nil {
		_, _ = g.gz.Write(p)
		return
	}
	_, _ = g.ResponseWriter.Write(p)
}

// Hijack lets the websocket upgrade take the connection.
func (g *gzipResponse) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := g.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("api: underlying ResponseWriter cannot hijack")
	}
	g.decided = true
	return h.Hijack()
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (g *gzipResponse) Unwrap() http.ResponseWriter { return g.ResponseWriter }

// finish ends the response: a body that never reached gzipMinBytes goes out as
// written, a compressed one has its stream closed.
func (g *gzipResponse) finish() {
	if !g.decided {
		g.start(false)
		if len(g.buf) > 0 {
			_, _ = g.ResponseWriter.Write(g.buf)
		}
		return
	}
	if g.gz != nil {
		_ = g.gz.Close()
		g.gz.Reset(nil)
		gzipPool.Put(g.gz)
		g.gz = nil
	}
}
