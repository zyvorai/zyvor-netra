// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunHTTPReportsABusyPortAndACleanStop(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Setenv("NETRA_TLS_CERT", "")
	t.Setenv("NETRA_TLS_KEY", "")
	t.Setenv("NETRA_AGENT_MTLS", "")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	t.Setenv("NETRA_LISTEN", l.Addr().String())
	done := make(chan error, 1)
	go func() { done <- runHTTP(context.Background(), log, http.NotFoundHandler(), false, false) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a listener that cannot bind must report an error")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("runHTTP did not return for a busy port")
	}

	t.Setenv("NETRA_LISTEN", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	go func() { done <- runHTTP(ctx, log, http.NotFoundHandler(), false, false) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("a requested stop is not an error: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("runHTTP did not stop with its context")
	}
}

// A stop must wait for the requests already being served: main closes the
// state store as soon as runHTTP returns.
func TestRunHTTPWaitsForInFlightRequestsOnStop(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Setenv("NETRA_TLS_CERT", "")
	t.Setenv("NETRA_TLS_KEY", "")
	t.Setenv("NETRA_AGENT_MTLS", "")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	t.Setenv("NETRA_LISTEN", addr)

	started := make(chan struct{})
	release := make(chan struct{})
	var finished atomic.Bool
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		finished.Store(true)
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runHTTP(ctx, log, h, false, false) }()
	go func() {
		for i := 0; i < 100; i++ {
			resp, err := http.Get("http://" + addr + "/")
			if err == nil {
				resp.Body.Close()
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("request never reached the handler")
	}
	cancel()
	select {
	case <-done:
		if !finished.Load() {
			t.Fatal("runHTTP returned while a request was still in flight")
		}
	case <-time.After(300 * time.Millisecond):
		close(release)
		<-done
		return
	}
	close(release)
}
