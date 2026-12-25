// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// captureStdout returns what fn prints to os.Stdout.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	fn()
	_ = w.Close()
	os.Stdout = old
	return <-done
}

func TestStreamHandlesAnEventLargerThan64KiB(t *testing.T) {
	big := strings.Repeat("x", 200<<10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\ndata: "+big+"\n\ndata: last\n\n")
	}))
	defer srv.Close()
	useTestServer(t, srv.URL)
	var err error
	out := captureStdout(t, func() { err = stream("/api/v1/events/stream") })
	if err != nil {
		t.Fatalf("stream ended with %v after a large event", err)
	}
	if !strings.Contains(out, "first\n") || !strings.Contains(out, big) || !strings.Contains(out, "last\n") {
		t.Fatalf("events were lost (output %d bytes)", len(out))
	}
}

func TestDoRequestRefusesAnOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("a", 2048))
	}))
	defer srv.Close()
	useTestServer(t, srv.URL)
	old := maxResponseBytes
	maxResponseBytes = 1024
	defer func() { maxResponseBytes = old }()
	if _, _, err := doRequest("GET", "/x", nil, nil); err == nil || !strings.Contains(err.Error(), "refusing to buffer") {
		t.Fatalf("want a refusal, got %v", err)
	}
	maxResponseBytes = 2048 // exactly at the cap is fine
	out, code, err := doRequest("GET", "/x", nil, nil)
	if err != nil || code != 200 || len(out) != 2048 {
		t.Fatalf("at the cap: len=%d code=%d err=%v", len(out), code, err)
	}
}

// An error event is the only way a started stream can report a failure.
func TestStreamReturnsAnErrorEvent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "event: flow\ndata: one\n\nevent: error\ndata: {\"error\":\"relay down\"}\n\n")
	}))
	defer srv.Close()
	useTestServer(t, srv.URL)
	var err error
	out := captureStdout(t, func() { err = stream("/api/v1/flows/stream") })
	if err == nil || !strings.Contains(err.Error(), "relay down") || out != "one\n" {
		t.Fatalf("err=%v output=%q", err, out)
	}
}
