// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package ringread is the read loop shared by the agent's BPF ring-buffer
// consumers. A reader that gave up on its first error left that sensor dead
// until the agent restarted, with nothing but one log line to show for it; this
// loop ends only when the reader is closed or the context is done, and slows
// down (rather than spinning) while reads keep failing.
package ringread

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/cilium/ebpf/ringbuf"
)

// Reader is the part of *ringbuf.Reader the loop uses.
type Reader interface {
	Read() (ringbuf.Record, error)
}

const (
	backoffMin = 10 * time.Millisecond
	backoffMax = time.Second
	// logEvery limits how often a persistent failure is logged.
	logEvery = 60
)

// Run reads records from rd and passes each to handle until rd is closed or ctx
// is done. name labels log lines. wait is time.After in production; tests
// substitute it to avoid real sleeps.
func Run(ctx context.Context, rd Reader, name string, log *slog.Logger, handle func(ringbuf.Record)) {
	run(ctx, rd, name, log, handle, func(d time.Duration) <-chan time.Time { return time.After(d) })
}

func run(ctx context.Context, rd Reader, name string, log *slog.Logger, handle func(ringbuf.Record), wait func(time.Duration) <-chan time.Time) {
	delay := time.Duration(0)
	failures := 0
	for {
		rec, err := rd.Read()
		if err == nil {
			delay, failures = 0, 0
			handle(rec)
			continue
		}
		if ctx.Err() != nil || errors.Is(err, ringbuf.ErrClosed) {
			return
		}
		if errors.Is(err, ringbuf.ErrFlushed) || errors.Is(err, os.ErrDeadlineExceeded) {
			continue // not failures: a flush or an expired deadline just ends one wait
		}
		failures++
		if failures == 1 || failures%logEvery == 0 {
			log.Warn("read ring buffer; retrying", "ring", name, "error", err, "failures", failures)
		}
		switch {
		case delay == 0:
			delay = backoffMin
		case delay < backoffMax:
			delay *= 2
			if delay > backoffMax {
				delay = backoffMax
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-wait(delay):
		}
	}
}
