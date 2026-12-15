// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/zyvorai/netra/internal/store"
)

func hubSessions(s *Server) int {
	s.captureHub.mu.Lock()
	defer s.captureHub.mu.Unlock()
	return len(s.captureHub.sessions)
}

// A viewer may name any node. The session it creates must go away when the
// viewer leaves and no agent is attached, or each distinct name leaks an entry.
func TestCaptureViewerOfUnknownNodeLeavesNoSession(t *testing.T) {
	t.Setenv("NETRA_API_KEY", testAPIKey)
	t.Setenv("NETRA_AGENT_KEY", "agent-key")
	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, store.New())
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	base := "ws" + strings.TrimPrefix(ts.URL, "http")
	for i := 0; i < 5; i++ {
		c, _, err := websocket.DefaultDialer.Dial(fmt.Sprintf("%s/api/v1/vms/ghost-%d/capture/ws", base, i), http.Header{"Authorization": {"Bearer " + testAPIKey}})
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for hubSessions(srv) != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := hubSessions(srv); n != 0 {
		t.Fatalf("%d capture sessions left behind by viewers of nodes with no agent", n)
	}
}

// When the agent leaves while a viewer is still watching, the viewer keeps its
// session, so a reconnecting agent feeds the same viewer.
func TestCaptureViewerKeepsItsSessionWhenTheAgentLeaves(t *testing.T) {
	hub := newCaptureHub()
	agent := hub.attachAgent("n1")
	c := &websocket.Conn{}
	agent.subscribe(c)
	hub.detachAgent("n1", agent)
	if hub.sessions["n1"] != agent {
		t.Fatal("session dropped while a viewer was still subscribed")
	}
	agent.unsubscribe(c)
	hub.release("n1", agent)
	if len(hub.sessions) != 0 {
		t.Fatal("idle session kept")
	}
}

// attachAgent / attachViewer must register atomically with release(): a
// session handed back to a caller is always the one in the map, so a viewer
// and an agent of the same node never end up on different sessions.
func TestCaptureHubAttachIsAtomicWithRelease(t *testing.T) {
	hub := newCaptureHub()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				var sess *captureSession
				conn := &websocket.Conn{}
				if g%2 == 0 {
					sess = hub.attachAgent("n1")
				} else {
					sess = hub.attachViewer("n1", conn)
				}
				hub.mu.Lock()
				cur := hub.sessions["n1"]
				hub.mu.Unlock()
				if cur != sess {
					t.Errorf("attached to a session that is not the node's live session")
					return
				}
				if g%2 == 0 {
					hub.detachAgent("n1", sess)
				} else {
					sess.unsubscribe(conn)
					hub.release("n1", sess)
				}
			}
		}(g)
	}
	wg.Wait()
}
