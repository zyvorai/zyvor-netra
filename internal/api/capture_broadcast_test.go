// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/zyvorai/netra/internal/capture"
)

// Two agent connections for one node both call broadcast. gorilla/websocket
// allows one writer at a time and panics on a second, so a duplicate agent
// stream could crash the controller.
func TestCaptureBroadcastIsSafeFromConcurrentSenders(t *testing.T) {
	sess := &captureSession{browsers: map[*websocket.Conn]struct{}{}, protoCounts: map[string]uint64{}, startedAt: time.Now()}
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	ready := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		sess.subscribe(c)
		close(ready)
	}))
	defer srv.Close()
	client, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	<-ready
	go func() { // drain
		for {
			if _, _, err := client.ReadMessage(); err != nil {
				return
			}
		}
	}()
	frame := make([]byte, 4096)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				sess.broadcast(frame)
			}
		}()
	}
	wg.Wait()
	sess.mu.Lock()
	n := len(sess.browsers)
	sess.mu.Unlock()
	if n != 1 {
		t.Fatalf("the browser was dropped after %d concurrent senders", 8)
	}
}

// The wire frame's protocol byte is at offset 18 of the header; the summary
// counts must bucket by it, not by a byte of the packet data.
func TestCaptureObserveMetaBucketsByFrameProtocol(t *testing.T) {
	sess := &captureSession{browsers: map[*websocket.Conn]struct{}{}, protoCounts: map[string]uint64{}, startedAt: time.Now()}
	sess.observeMeta(capture.EncodeFrame(capture.Frame{OrigLen: 60, Family: 4, Protocol: 6, Data: make([]byte, 60)}))
	sess.observeMeta(capture.EncodeFrame(capture.Frame{OrigLen: 60, Family: 4, Protocol: 17, Data: make([]byte, 60)}))
	sess.observeMeta(capture.EncodeFrame(capture.Frame{OrigLen: 0, Family: 4, Protocol: 1}))
	got := sess.summary().ProtocolCounts
	if got["tcp"] != 1 || got["udp"] != 1 || got["icmp"] != 1 || got["other"] != 0 {
		t.Fatalf("protocol counts wrong: %v", got)
	}
}
