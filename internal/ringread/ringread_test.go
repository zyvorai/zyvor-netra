// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package ringread

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
)

type step struct {
	rec ringbuf.Record
	err error
}

type fakeReader struct {
	steps []step
	i     int
}

func (f *fakeReader) Read() (ringbuf.Record, error) {
	s := f.steps[f.i]
	if f.i < len(f.steps)-1 {
		f.i++
	}
	return s.rec, s.err
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func rec(b string) ringbuf.Record { return ringbuf.Record{RawSample: []byte(b)} }

func TestRunSurvivesTransientErrorsAndStopsOnClose(t *testing.T) {
	boom := errors.New("epoll wait: transient")
	f := &fakeReader{steps: []step{
		{rec: rec("a")}, {err: boom}, {err: boom}, {rec: rec("b")},
		{err: ringbuf.ErrFlushed}, {rec: rec("c")}, {err: ringbuf.ErrClosed},
	}}
	var got []string
	var delays []time.Duration
	wait := func(d time.Duration) <-chan time.Time {
		delays = append(delays, d)
		ch := make(chan time.Time, 1)
		ch <- time.Now()
		return ch
	}
	run(context.Background(), f, "test", quiet(), func(r ringbuf.Record) { got = append(got, string(r.RawSample)) }, wait)
	if len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "c" {
		t.Fatalf("records after errors = %v, want [a b c]", got)
	}
	if len(delays) != 2 || delays[0] != backoffMin || delays[1] != 2*backoffMin {
		t.Fatalf("backoff delays = %v, want %v then %v", delays, backoffMin, 2*backoffMin)
	}
}

func TestRunBackoffIsCappedAndResetsAfterSuccess(t *testing.T) {
	boom := errors.New("persistent")
	steps := make([]step, 0, 40)
	for i := 0; i < 20; i++ {
		steps = append(steps, step{err: boom})
	}
	steps = append(steps, step{rec: rec("ok")}, step{err: boom}, step{err: ringbuf.ErrClosed})
	f := &fakeReader{steps: steps}
	var delays []time.Duration
	wait := func(d time.Duration) <-chan time.Time {
		delays = append(delays, d)
		ch := make(chan time.Time, 1)
		ch <- time.Now()
		return ch
	}
	run(context.Background(), f, "test", quiet(), func(ringbuf.Record) {}, wait)
	for _, d := range delays {
		if d > backoffMax {
			t.Fatalf("delay %v above the cap %v", d, backoffMax)
		}
	}
	if len(delays) != 21 || delays[19] != backoffMax || delays[20] != backoffMin {
		t.Fatalf("want the cap after 20 failures and a reset after the success, got %v", delays)
	}
}

func TestRunReturnsWhenTheContextEndsDuringBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := &fakeReader{steps: []step{{err: errors.New("persistent")}}}
	done := make(chan struct{})
	go func() {
		run(ctx, f, "test", quiet(), func(ringbuf.Record) {}, func(time.Duration) <-chan time.Time { return nil })
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after the context was cancelled")
	}
}
