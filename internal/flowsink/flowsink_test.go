// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package flowsink

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/flowlog"
)

type request struct {
	path, query string
	header      http.Header
	body        string
}

type fake struct {
	mu   sync.Mutex
	got  []request
	code func(n int) int // status for the n-th request, from 1
	body string
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		w.WriteHeader(400)
		return
	}
	b, _ := io.ReadAll(zr)
	f.mu.Lock()
	f.got = append(f.got, request{r.URL.Path, r.URL.Query().Get("query"), r.Header.Clone(), string(b)})
	n := len(f.got)
	f.mu.Unlock()
	if f.code != nil {
		w.WriteHeader(f.code(n))
	}
	_, _ = io.WriteString(w, f.body)
}

func (f *fake) requests() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]request(nil), f.got...)
}

func records(n int) []flowlog.Record {
	out := make([]flowlog.Record, n)
	for i := range out {
		out[i] = flowlog.Record{
			ObservedAt: time.Date(2026, 1, 2, 3, 4, 5, 6e6, time.UTC),
			Node:       "n1", Namespace: "shop", Pod: "api", Peer: "10.0.0.1", Port: 5432,
			Protocol: "tcp", Packets: 2, Bytes: 100,
		}
	}
	return out
}

func start(t *testing.T, opts Options, logs io.Writer, dests ...*Destination) (*Exporter, func()) {
	t.Helper()
	if logs == nil {
		logs = io.Discard
	}
	e, err := New(opts, slog.New(slog.NewTextHandler(logs, nil)), dests...)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range e.workers {
		w.backoff = time.Millisecond
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()
	stop := sync.OnceFunc(func() { cancel(); <-done })
	t.Cleanup(stop)
	return e, stop
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out")
		}
	}
}

func clickhouse(t *testing.T, c ClickHouseConfig) *Destination {
	t.Helper()
	d, err := NewClickHouse(c)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestClickHouseBatchesAndAuthenticates(t *testing.T) {
	f := &fake{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	d := clickhouse(t, ClickHouseConfig{URL: srv.URL, Database: "net", User: "w", Password: "s3cretpw"})
	e, stop := start(t, Options{Batch: 2, Interval: 10 * time.Millisecond}, nil, d)
	e.Enqueue(records(5))
	waitFor(t, func() bool { return e.Stats()[0].Sent == 5 })
	stop()
	got := f.requests()
	rows := 0
	for _, r := range got {
		if r.query != "INSERT INTO `net`.`netra_flows` FORMAT JSONEachRow" {
			t.Fatalf("query %q", r.query)
		}
		if r.header.Get("X-ClickHouse-User") != "w" || r.header.Get("X-ClickHouse-Key") != "s3cretpw" {
			t.Fatal("auth headers missing")
		}
		lines := strings.Split(strings.TrimSpace(r.body), "\n")
		if len(lines) > 2 {
			t.Fatalf("batch of %d", len(lines))
		}
		for _, l := range lines {
			var row map[string]any
			if err := json.Unmarshal([]byte(l), &row); err != nil {
				t.Fatal(err)
			}
			if row["observed_at"] != "2026-01-02 03:04:05.006" || row["bytes"] != float64(100) || row["namespace"] != "shop" {
				t.Fatalf("row %v", row)
			}
			rows++
		}
	}
	if rows != 5 {
		t.Fatalf("rows %d", rows)
	}
}

func TestOTLPLogsAndPartialSuccess(t *testing.T) {
	f := &fake{body: `{"partialSuccess":{"rejectedLogRecords":"1"}}`}
	srv := httptest.NewServer(f)
	defer srv.Close()
	d, err := NewOTLP(OTLPConfig{Endpoint: srv.URL, Headers: map[string]string{"Authorization": "Bearer tok-abcdefgh"}})
	if err != nil {
		t.Fatal(err)
	}
	e, _ := start(t, Options{Batch: 3}, nil, d)
	e.Enqueue(records(3))
	waitFor(t, func() bool { s := e.Stats()[0]; return s.Sent == 2 && s.DroppedFailed == 1 })
	r := f.requests()[0]
	if r.path != "/v1/logs" || r.header.Get("Authorization") != "Bearer tok-abcdefgh" {
		t.Fatalf("request %s %v", r.path, r.header)
	}
	var doc struct {
		ResourceLogs []struct {
			ScopeLogs []struct {
				LogRecords []otlpLog `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	if err := json.Unmarshal([]byte(r.body), &doc); err != nil {
		t.Fatal(err)
	}
	logs := doc.ResourceLogs[0].ScopeLogs[0].LogRecords
	if len(logs) != 3 || logs[0].TimeUnixNano != "1767323045006000000" {
		t.Fatalf("logs %+v", logs)
	}
}

func TestRetryThenSuccessAndPermanentDrop(t *testing.T) {
	f := &fake{code: func(n int) int {
		switch n {
		case 1, 2:
			return 503
		case 4:
			return 400
		}
		return 200
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	e, _ := start(t, Options{Batch: 1}, nil, clickhouse(t, ClickHouseConfig{URL: srv.URL}))
	e.Enqueue(records(1))
	waitFor(t, func() bool { return e.Stats()[0].Sent == 1 })
	e.Enqueue(records(1))
	waitFor(t, func() bool { return e.Stats()[0].DroppedFailed == 1 })
	if s := e.Stats()[0]; s.SendErrors != 3 || len(f.requests()) != 4 {
		t.Fatalf("stats %+v requests %d", s, len(f.requests()))
	}
}

func TestGivesUpAfterMaxAttemptsAndRedacts(t *testing.T) {
	// A destination that echoes the credential back in its error.
	f := &fake{code: func(int) int { return 403 }, body: "bad key hunter2hunter2"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	var logs syncBuffer
	e, stop := start(t, Options{Batch: 1}, &logs, clickhouse(t, ClickHouseConfig{URL: srv.URL, User: "u", Password: "hunter2hunter2"}))
	for _, w := range e.workers {
		w.backoff = time.Microsecond
	}
	e.Enqueue(records(1))
	waitFor(t, func() bool { return e.Stats()[0].DroppedFailed == 1 })
	stop()
	if n := len(f.requests()); n != maxAttempts {
		t.Fatalf("attempts %d", n)
	}
	if out := logs.String(); strings.Contains(out, "hunter2") || !strings.Contains(out, "[redacted]") {
		t.Fatalf("log: %s", out)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// A hung destination must not slow Enqueue; the overflow is counted.
func TestEnqueueNeverBlocks(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	e, stop := start(t, Options{Queue: 10, Batch: 5, Timeout: 100 * time.Millisecond}, nil, clickhouse(t, ClickHouseConfig{URL: srv.URL}))
	began := time.Now()
	for range 1000 {
		e.Enqueue(records(1))
	}
	if d := time.Since(began); d > time.Second {
		t.Fatalf("enqueue took %v", d)
	}
	s := e.Stats()[0]
	if s.Queued > 10 || s.DroppedQueueFull < 980 {
		t.Fatalf("stats %+v", s)
	}
	stop()
	s = e.Stats()[0]
	if total := s.DroppedQueueFull + s.DroppedShutdown + s.DroppedFailed + s.Sent; total != 1000 || s.Queued != 0 {
		t.Fatalf("unaccounted records %+v", s)
	}
}

func TestShutdownFlushes(t *testing.T) {
	f := &fake{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	e, stop := start(t, Options{Batch: 100, Interval: time.Hour}, nil, clickhouse(t, ClickHouseConfig{URL: srv.URL}))
	e.Enqueue(records(7))
	stop()
	if s := e.Stats()[0]; s.Sent != 7 {
		t.Fatalf("stats %+v", s)
	}
}

func TestTLSVerifiedByDefault(t *testing.T) {
	srv := httptest.NewTLSServer(&fake{})
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		tls  TLSConfig
		ok   bool
	}{{"default", TLSConfig{}, false}, {"ca", TLSConfig{CAFile: ca}, true}, {"skip", TLSConfig{InsecureSkipVerify: true}, true}} {
		e, err := New(Options{}, slog.New(slog.DiscardHandler), clickhouse(t, ClickHouseConfig{URL: srv.URL, TLS: tc.tls}))
		if err != nil {
			t.Fatal(err)
		}
		if err := e.workers[0].send(context.Background(), records(1)); (err == nil) != tc.ok {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}

func TestConfigRejected(t *testing.T) {
	for _, c := range []ClickHouseConfig{
		{URL: ""}, {URL: "ftp://h"}, {URL: "http://u:pw-secret@h"}, {URL: "http://h?password=pw-secret"},
		{URL: "http://u:pw-secret@[bad"}, {URL: "http://h", Table: "a;drop"}, {URL: "http://h", Database: "a.b"},
		{URL: "http://h", Password: "x"}, {URL: "http://h", User: "a\nb"},
	} {
		if _, err := NewClickHouse(c); err == nil {
			t.Errorf("accepted %+v", c)
		} else if strings.Contains(err.Error(), "pw-secret") {
			t.Errorf("error leaks credential: %v", err)
		}
	}
	for _, u := range []string{"", "grpc://h", "http://h/v1/logs"} {
		if _, err := NewOTLP(OTLPConfig{Endpoint: u}); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
}
