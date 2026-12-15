// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agent

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/zyvorai/netra/internal/capture"
	"github.com/zyvorai/netra/internal/models"
)

// stuckBackend never closes its Frames channel, like a backend whose
// readers have exited without closing the merged channel.
type stuckBackend struct {
	frames chan capture.Frame
	closed atomic.Bool
}

func (b *stuckBackend) Frames() <-chan capture.Frame { return b.frames }
func (b *stuckBackend) Close() error                 { b.closed.Store(true); return nil }

// A stopped capture must end its stream goroutine and drop the WebSocket to
// the controller even when the backend never closes its frame channel.
func TestRunCaptureStreamReturnsOnCancel(t *testing.T) {
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	connected := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		close(connected)
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), server: srv.URL, node: "n1", wsDialer: websocket.DefaultDialer}
	ctx, cancel := context.WithCancel(context.Background())
	be := &stuckBackend{frames: make(chan capture.Frame)}
	done := make(chan struct{})
	go func() { a.runCaptureStream(ctx, be); close(done) }()
	<-connected
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runCaptureStream still blocked after its context was cancelled")
	}
}

// A stream that ended on its own (dial failure, write error) must not leave
// the unchanged desired spec looking active forever.
func TestApplyCaptureRestartsEndedStream(t *testing.T) {
	spec := models.CaptureSpec{Node: "n", Protocol: "tcp", Port: 443, ExpiresAt: time.Now().Add(time.Hour)}
	a := &Agent{activeCapture: &spec}
	live := make(chan struct{})
	a.captureDone = live
	if err := a.applyCapture(context.Background(), &spec); err != nil {
		t.Fatalf("running stream with unchanged spec must be a no-op, got %v", err)
	}
	ended := make(chan struct{})
	close(ended)
	a.captureDone = ended
	// No capture_spec map on this host: reaching it proves a restart was attempted.
	if err := a.applyCapture(context.Background(), &spec); err == nil {
		t.Fatal("an ended stream with an unchanged spec must be restarted, not skipped")
	}
}
