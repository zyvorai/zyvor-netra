// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package flowsink streams flow-history deltas to external stores: OTLP logs
// over HTTP and ClickHouse over its HTTP interface. It is optional, off by
// default and best-effort. Each destination has its own bounded queue and
// worker, so a slow or dead one never delays agent reports or the other.
package flowsink

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/zyvorai/netra/internal/flowlog"
	"github.com/zyvorai/netra/internal/pushfeed"
)

const (
	DefaultQueue    = 10000
	DefaultBatch    = 500
	DefaultInterval = 5 * time.Second
	DefaultTimeout  = 10 * time.Second

	maxQueue    = 1000000
	maxBatch    = 10000
	maxAttempts = 8
	minBackoff  = 500 * time.Millisecond
	maxBackoff  = 30 * time.Second
	// drainTimeout bounds the last flush at shutdown or HA demotion.
	drainTimeout = 3 * time.Second
)

// Options bound each destination's queue and requests. Zero means default.
type Options struct {
	Queue    int
	Batch    int
	Interval time.Duration // longest a record waits for a batch to fill
	Timeout  time.Duration // one HTTP request
}

func (o Options) normalize() Options {
	if o.Queue <= 0 {
		o.Queue = DefaultQueue
	}
	o.Queue = min(o.Queue, maxQueue)
	if o.Batch <= 0 {
		o.Batch = DefaultBatch
	}
	o.Batch = min(o.Batch, maxBatch, o.Queue)
	if o.Interval <= 0 {
		o.Interval = DefaultInterval
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	return o
}

// TLSConfig adjusts certificate verification, which is on unless
// InsecureSkipVerify is set.
type TLSConfig struct {
	CAFile             string // PEM, added to the system roots
	InsecureSkipVerify bool
}

// Destination is one configured store. Build one with NewOTLP or NewClickHouse.
type Destination struct {
	name    string
	url     string
	headers map[string]string // credentials live here; never logged
	secrets []string          // redacted from anything logged
	tls     TLSConfig
	encode  func([]flowlog.Record) ([]byte, error)
	// check inspects a 2xx answer; it returns how many records the
	// destination says it refused.
	check func(http.Header, []byte) (rejected int, err error)
}

func parseBaseURL(what, raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		// url.Error repeats the input, which may hold a password.
		return nil, fmt.Errorf("%s url does not parse", what)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%s url must be http or https", what)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("%s url has no host", what)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%s url must not embed credentials", what)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%s url must not carry a query or fragment", what)
	}
	return u, nil
}

func checkHeaders(what string, h map[string]string) error {
	for k, v := range h {
		if strings.TrimSpace(k) == "" || strings.ContainsAny(k+v, "\r\n") {
			return fmt.Errorf("%s header has an empty name or a newline", what)
		}
	}
	return nil
}

// Exporter implements flowlog.Exporter.
type Exporter struct {
	workers []*worker
}

var _ flowlog.Exporter = (*Exporter)(nil)

// New validates the destinations so a bad setting fails at startup.
func New(opts Options, log *slog.Logger, dests ...*Destination) (*Exporter, error) {
	if len(dests) == 0 {
		return nil, errors.New("no flow export destination")
	}
	if log == nil {
		log = slog.Default()
	}
	opts = opts.normalize()
	e := &Exporter{}
	for _, d := range dests {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		conf := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: d.tls.InsecureSkipVerify}
		if d.tls.CAFile != "" {
			pem, err := os.ReadFile(d.tls.CAFile)
			if err != nil {
				return nil, fmt.Errorf("%s CA file: %w", d.name, err)
			}
			pool, err := x509.SystemCertPool()
			if err != nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("%s CA file holds no certificate", d.name)
			}
			conf.RootCAs = pool
		}
		transport.TLSClientConfig = conf
		if d.tls.InsecureSkipVerify {
			log.Warn("flow export TLS verification is disabled", "sink", d.name)
		}
		if strings.HasPrefix(d.url, "http://") && len(d.secrets) > 0 {
			log.Warn("flow export sends credentials over plain http", "sink", d.name)
		}
		e.workers = append(e.workers, &worker{
			dest: d, opts: opts, log: log, wake: make(chan struct{}, 1),
			backoff: minBackoff,
			client: &http.Client{
				Timeout: opts.Timeout, Transport: transport,
				// A redirected POST drops the data, and could carry an API
				// key header to another host.
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			},
		})
	}
	return e, nil
}

// Enqueue never blocks on I/O. Records that do not fit are dropped and counted.
func (e *Exporter) Enqueue(recs []flowlog.Record) {
	for _, w := range e.workers {
		w.enqueue(recs)
	}
}

// Stats returns one entry per destination.
func (e *Exporter) Stats() []flowlog.ExportStats {
	out := make([]flowlog.ExportStats, 0, len(e.workers))
	for _, w := range e.workers {
		w.mu.Lock()
		st := w.stats
		st.Sink, st.Queued = w.dest.name, len(w.queue)
		w.mu.Unlock()
		out = append(out, st)
	}
	return out
}

// Run sends until ctx ends, then makes one bounded attempt to flush.
func (e *Exporter) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, w := range e.workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.run(ctx)
		}()
	}
	wg.Wait()
}

type worker struct {
	dest    *Destination
	opts    Options
	client  *http.Client
	log     *slog.Logger
	wake    chan struct{}
	backoff time.Duration // first retry delay

	mu    sync.Mutex
	queue []flowlog.Record
	stats flowlog.ExportStats
}

func (w *worker) enqueue(recs []flowlog.Record) {
	w.mu.Lock()
	n := max(min(len(recs), w.opts.Queue-len(w.queue)), 0)
	w.queue = append(w.queue, recs[:n]...)
	w.stats.DroppedQueueFull += uint64(len(recs) - n)
	full := len(w.queue) >= w.opts.Batch
	w.mu.Unlock()
	if full {
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

// take removes up to one batch, or nothing if fewer than least are waiting.
func (w *worker) take(least int) []flowlog.Record {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.queue) < least {
		return nil
	}
	n := min(len(w.queue), w.opts.Batch)
	batch := append([]flowlog.Record(nil), w.queue[:n]...)
	w.queue = w.queue[n:]
	return batch
}

func (w *worker) count(f func(*flowlog.ExportStats)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f(&w.stats)
}

func (w *worker) run(ctx context.Context) {
	tick := time.NewTicker(w.opts.Interval)
	defer tick.Stop()
	for {
		least := w.opts.Batch
		select {
		case <-ctx.Done():
			w.drain(nil)
			return
		case <-w.wake:
		case <-tick.C:
			least = 1
		}
		for batch := w.take(least); batch != nil; batch = w.take(least) {
			if !w.deliver(ctx, batch) {
				w.drain(batch)
				return
			}
		}
	}
}

// deliver sends one batch, retrying with backoff. It returns false, with the
// batch still undelivered, only when ctx ends.
func (w *worker) deliver(ctx context.Context, batch []flowlog.Record) bool {
	wait := w.backoff
	for attempt := 1; ; attempt++ {
		if ctx.Err() != nil {
			return false
		}
		err := w.send(ctx, batch)
		if err == nil {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		w.count(func(s *flowlog.ExportStats) { s.SendErrors++ })
		if pushfeed.IsPermanent(err) || attempt >= maxAttempts {
			w.count(func(s *flowlog.ExportStats) { s.DroppedFailed += uint64(len(batch)) })
			w.log.Warn("flow export batch dropped", "sink", w.dest.name, "records", len(batch), "attempts", attempt, "error", w.redact(err))
			return true
		}
		if attempt == 1 {
			w.log.Warn("flow export failed, retrying", "sink", w.dest.name, "error", w.redact(err))
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait/2 + rand.N(wait/2+1)):
		}
		wait = min(wait*2, maxBackoff)
	}
}

// drain flushes what is left at shutdown, one attempt per batch, and counts
// whatever could not be sent.
func (w *worker) drain(batch []flowlog.Record) {
	ctx, cancel := context.WithTimeout(context.Background(), drainTimeout)
	defer cancel()
	if batch == nil {
		batch = w.take(1)
	}
	for ; batch != nil; batch = w.take(1) {
		if err := w.send(ctx, batch); err != nil {
			w.mu.Lock()
			lost := len(batch) + len(w.queue)
			w.queue = nil
			w.stats.DroppedShutdown += uint64(lost)
			w.mu.Unlock()
			w.log.Warn("flow export records not sent at shutdown", "sink", w.dest.name, "records", lost, "error", w.redact(err))
			return
		}
	}
}

func (w *worker) redact(err error) string {
	s := err.Error()
	for _, secret := range w.dest.secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[redacted]")
		}
	}
	return s
}

func (w *worker) send(ctx context.Context, batch []flowlog.Record) error {
	body, err := w.dest.encode(batch)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(body); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.dest.url, &buf)
	if err != nil {
		return err
	}
	for k, v := range w.dest.headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := w.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &pushfeed.StatusError{Code: resp.StatusCode, Body: string(answer[:min(len(answer), 512)])}
	}
	rejected := 0
	if w.dest.check != nil {
		if rejected, err = w.dest.check(resp.Header, answer); err != nil {
			return err
		}
	}
	rejected = max(min(rejected, len(batch)), 0)
	w.count(func(s *flowlog.ExportStats) {
		s.Sent += uint64(len(batch) - rejected)
		s.DroppedFailed += uint64(rejected)
	})
	if rejected > 0 {
		w.log.Warn("flow export destination rejected records", "sink", w.dest.name, "records", rejected)
	}
	return nil
}
