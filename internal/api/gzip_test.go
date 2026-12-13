// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

func bigJSON() string {
	return `{"items":[` + strings.Repeat(`{"node":"n1","count":1234567},`, 400) + `{}]}`
}

func gzServe(h http.Handler, method, acceptEnc string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/v1/agents", nil)
	if acceptEnc != "" {
		req.Header.Set("Accept-Encoding", acceptEnc)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func jsonHandler(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, body)
	})
}

func TestGzipJSONCompressesLargeGETWhenAsked(t *testing.T) {
	body := bigJSON()
	rec := gzServe(gzipJSON(jsonHandler(body)), "GET", "gzip, deflate")
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", rec.Header().Get("Content-Encoding"))
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Accept-Encoding") {
		t.Fatalf("Vary = %q, want Accept-Encoding", rec.Header().Get("Vary"))
	}
	if rec.Body.Len() >= len(body)/4 {
		t.Fatalf("compressed body %d bytes of %d: not compressed", rec.Body.Len(), len(body))
	}
	zr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(zr)
	if string(got) != body {
		t.Fatal("decompressed body differs from what the handler wrote")
	}
}

func TestGzipJSONLeavesOtherResponsesAlone(t *testing.T) {
	big := bigJSON()
	cases := map[string]*httptest.ResponseRecorder{
		"no Accept-Encoding": gzServe(gzipJSON(jsonHandler(big)), "GET", ""),
		"identity only":      gzServe(gzipJSON(jsonHandler(big)), "GET", "identity"),
		"gzip refused (q=0)": gzServe(gzipJSON(jsonHandler(big)), "GET", "gzip;q=0"),
		"POST (receipts)":    gzServe(gzipJSON(jsonHandler(big)), "POST", "gzip"),
		"small body":         gzServe(gzipJSON(jsonHandler(`{"ok":true}`)), "GET", "gzip"),
	}
	for name, rec := range cases {
		if rec.Header().Get("Content-Encoding") != "" {
			t.Errorf("%s: Content-Encoding = %q, want none", name, rec.Header().Get("Content-Encoding"))
		}
	}
	if got := cases["no Accept-Encoding"].Body.String(); got != big {
		t.Error("an uncompressed response must be byte-identical to what the handler wrote")
	}
	if cases["small body"].Body.String() != `{"ok":true}` {
		t.Error("a small body must pass through unchanged")
	}
	for _, ct := range []string{"text/event-stream", "text/csv", "application/octet-stream", "application/vnd.tcpdump.pcap"} {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", ct)
			_, _ = io.WriteString(w, big)
		})
		if rec := gzServe(gzipJSON(h), "GET", "gzip"); rec.Header().Get("Content-Encoding") != "" {
			t.Errorf("%s must not be compressed", ct)
		}
	}
	pre := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "br")
		_, _ = io.WriteString(w, big)
	})
	if rec := gzServe(gzipJSON(pre), "GET", "gzip"); rec.Header().Get("Content-Encoding") != "br" {
		t.Error("a handler's own Content-Encoding must be left alone")
	}
}

func TestGzipJSONDropsStaleContentLength(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "99999")
		_, _ = io.WriteString(w, bigJSON())
	})
	if rec := gzServe(gzipJSON(h), "GET", "gzip"); rec.Header().Get("Content-Length") != "" {
		t.Errorf("Content-Length = %q, a compressed body must not keep the plain length", rec.Header().Get("Content-Length"))
	}
}

func TestGzipJSONKeepsFlushAndWebsocketUpgradeWorking(t *testing.T) {
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.WriteMessage(websocket.TextMessage, []byte("hello"))
	})
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		f, ok := w.(http.Flusher)
		if !ok {
			t.Error("the wrapped writer lost http.Flusher")
			return
		}
		_, _ = io.WriteString(w, "data: 1\n\n")
		f.Flush()
	})
	srv := httptest.NewServer(gzipJSON(mux))
	defer srv.Close()
	hdr := http.Header{"Accept-Encoding": []string{"gzip"}}
	c, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/ws", hdr)
	if err != nil {
		t.Fatalf("websocket upgrade through the middleware failed: %v", err)
	}
	defer c.Close()
	if _, msg, err := c.ReadMessage(); err != nil || string(msg) != "hello" {
		t.Fatalf("websocket read = %q, %v", msg, err)
	}
	req, _ := http.NewRequest("GET", srv.URL+"/sse", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 16)
	n, _ := resp.Body.Read(buf)
	if string(buf[:n]) != "data: 1\n\n" {
		t.Fatalf("SSE read = %q", buf[:n])
	}
}
