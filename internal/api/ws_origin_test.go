// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/zyvorai/netra/internal/store"
)

// The session cookie is SameSite=Strict, which keeps other sites out but not a
// page on a sibling host or port of the same site (another app behind the same
// domain, or on another port of the same address). A browser sends Origin on a
// websocket handshake and the upgrader accepted every one, so such a page could
// open the signed-in user's pod shell or capture view. Only the console's own
// origin, a listed one, or a caller that sends no Origin (netractl, scripts) may.
func TestConsoleWebsocketsRefuseForeignOrigins(t *testing.T) {
	t.Setenv("NETRA_API_KEY", testAPIKey)
	t.Setenv("NETRA_AGENT_KEY", "agent-key")
	t.Setenv("NETRA_WORKLOAD_CONSOLE", "true")
	t.Setenv("NETRA_WS_ALLOWED_ORIGINS", "https://console.example.com, https://ops.example.org")
	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, store.New())
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/vms/n1/capture/ws"
	self := ts.URL // http://127.0.0.1:port, this server's own origin

	dial := func(origin string) (*http.Response, error) {
		h := http.Header{"Authorization": {"Bearer " + testAPIKey}}
		if origin != "" {
			h.Set("Origin", origin)
		}
		c, resp, err := websocket.DefaultDialer.Dial(wsURL, h)
		if err == nil {
			_ = c.Close()
		}
		return resp, err
	}
	for _, tc := range []struct {
		name, origin string
		ok           bool
	}{
		{"no Origin header (CLI, script)", "", true},
		{"the console's own origin", self, true},
		{"a listed origin", "https://console.example.com", true},
		{"a second listed origin", "https://ops.example.org", true},
		{"another site", "https://evil.example", false},
		{"a sibling port on the same host", strings.Replace(self, ts.Listener.Addr().String(), "127.0.0.1:1", 1), false},
		{"a look-alike of a listed origin", "https://console.example.com.evil.example", false},
		{"the null origin", "null", false},
	} {
		resp, err := dial(tc.origin)
		if tc.ok && err != nil {
			t.Errorf("%s: refused: %v", tc.name, err)
		}
		if !tc.ok {
			if err == nil {
				t.Errorf("%s: a foreign origin opened a websocket", tc.name)
			} else if resp == nil || resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s: err=%v resp=%v, want 403", tc.name, err, resp)
			}
		}
	}
}

// A capture viewer never sends anything, yet gorilla buffers a whole message of
// any size by default, so a read-only user could make the controller hold as
// much memory as they could send. The viewer is cut off at a small limit.
func TestCaptureViewerRefusesOversizedMessages(t *testing.T) {
	t.Setenv("NETRA_API_KEY", testAPIKey)
	t.Setenv("NETRA_AGENT_KEY", "agent-key")
	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, store.New())
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	// The server closes as soon as it reads an oversized frame header. With the
	// default 4 KiB write buffer the client sends a 16 KiB message in several
	// chunks, and a later chunk could meet the closed socket ("broken pipe"),
	// which made this test fail about one run in four under -race. A buffer
	// larger than the message sends the whole frame in one write.
	dialer := websocket.Dialer{WriteBufferSize: 64 << 10}
	c, _, err := dialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http")+"/api/v1/vms/n1/capture/ws",
		http.Header{"Authorization": {"Bearer " + testAPIKey}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Over the 4 KiB limit, yet small enough that the write completes before the server closes.
	if err := c.WriteMessage(websocket.BinaryMessage, make([]byte, 16<<10)); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _, err = c.ReadMessage()
	var ce *websocket.CloseError
	if !errors.As(err, &ce) || ce.Code != websocket.CloseMessageTooBig {
		t.Fatalf("read returned %v, want a close with code 1009 (message too big)", err)
	}
}
