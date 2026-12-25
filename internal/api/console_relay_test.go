// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/zyvorai/netra/internal/kube"
	"github.com/zyvorai/netra/internal/store"
)

// The shell proxy passes the command to the API server as separate arguments,
// frames keystrokes on the stdin channel and window sizes on the resize
// channel, and hands back output without the channel byte.
func TestPodExecRelaysBothDirections(t *testing.T) {
	seen := make(chan *http.Request, 1)
	frames := make(chan []byte, 2)
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r
		c, err := (&websocket.Upgrader{Subprotocols: []string{"v4.channel.k8s.io"}}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for range 2 {
			_, b, err := c.ReadMessage()
			if err != nil {
				return
			}
			frames <- b
		}
		_ = c.WriteMessage(websocket.BinaryMessage, []byte("\x01out"))
		_ = c.WriteMessage(websocket.BinaryMessage, []byte("\x03boom"))
		_, _, _ = c.ReadMessage()
	}))
	defer apiServer.Close()

	t.Setenv("NETRA_API_KEY", "k")
	t.Setenv("NETRA_WORKLOAD_CONSOLE", "true")
	srv := httptest.NewServer(New(slog.New(slog.NewTextHandler(io.Discard, nil)),
		kube.NewForTesting(apiServer.URL, apiServer.Client()), nil, store.New()).Handler())
	defer srv.Close()

	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/pods/shop/web-1/exec?container=app&command=ls+-l+%2Ftmp"
	ws, _, err := websocket.DefaultDialer.Dial(u, http.Header{"Authorization": {"Bearer k"}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))

	r := <-seen
	q := r.URL.Query()
	if r.URL.Path != "/api/v1/namespaces/shop/pods/web-1/exec" || q.Get("container") != "app" ||
		!slices.Equal(q["command"], []string{"ls", "-l", "/tmp"}) {
		t.Fatalf("API server got %s?%s", r.URL.Path, r.URL.RawQuery)
	}
	if err := ws.WriteMessage(websocket.TextMessage, []byte(`{"type":"resize","cols":80,"rows":24}`)); err != nil {
		t.Fatal(err)
	}
	if err := ws.WriteMessage(websocket.TextMessage, []byte("id\n")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\x04" + `{"Height":24,"Width":80}`, "\x00id\n"} {
		select {
		case got := <-frames:
			if string(got) != want {
				t.Fatalf("frame %q, want %q", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no frame %q", want)
		}
	}
	for _, want := range []string{"out", "\r\n[exec] boom"} {
		_, got, err := ws.ReadMessage()
		if err != nil || string(got) != want {
			t.Fatalf("browser got %q (%v), want %q", got, err, want)
		}
	}
	if _, _, err := ws.ReadMessage(); err == nil {
		t.Fatal("the session must end after the error channel")
	}
}

func TestPodLogsReachTheBrowserAsEvents(t *testing.T) {
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/namespaces/shop/pods/web-1/log" || r.URL.RawQuery != "tailLines=500" {
			t.Errorf("API server got %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		_, _ = io.WriteString(w, "first\n\nevent: done\n")
	}))
	defer apiServer.Close()
	t.Setenv("NETRA_API_KEY", "k")
	t.Setenv("NETRA_WORKLOAD_CONSOLE", "true")
	h := New(slog.New(slog.NewTextHandler(io.Discard, nil)),
		kube.NewForTesting(apiServer.URL, apiServer.Client()), nil, store.New()).Handler()
	// tailLines outside 1..10000 falls back to the default.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/pods/shop/web-1/logs?follow=false&tailLines=999999", nil)
	req.Header.Set("Authorization", "Bearer k")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	// A log line is JSON-quoted, so it cannot forge an event of its own.
	for _, want := range []string{"event: log\ndata: \"first\"\n\n", "data: \"event: done\"\n\n"} {
		if !strings.Contains(rr.Body.String(), want) {
			t.Fatalf("missing %q in %q", want, rr.Body.String())
		}
	}
}
