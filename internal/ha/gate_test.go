package ha

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGateReadinessAndFollowerRejection(t *testing.T) {
	g := NewGate("pod-a", "0.8.0")
	for _, tc := range []struct {
		path string
		want int
	}{{"/livez", 200}, {"/healthz", 200}, {"/readyz", 503}, {"/api/v1/status", 503}} {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("%s: got %d want %d", tc.path, w.Code, tc.want)
		}
	}
	g.Promote(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	for _, tc := range []struct {
		path string
		want int
	}{{"/readyz", 200}, {"/api/v1/status", http.StatusTeapot}} {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("leader %s: got %d want %d", tc.path, w.Code, tc.want)
		}
	}
	g.Demote()
	w := httptest.NewRecorder()
	g.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected demoted gate to be unready, got %d", w.Code)
	}
}

// demoteWithin runs Demote and reports whether it returned in time. Before the
// fix it waited for every in-flight request, so one long-lived session (a shell,
// a log follow, an agent's capture stream) held the old leader's store and lock
// and failover could not complete until that session ended.
func demoteWithin(t *testing.T, g *Gate, d time.Duration) (drained, returned bool) {
	t.Helper()
	res := make(chan bool, 1)
	go func() { res <- g.Demote() }()
	select {
	case drained = <-res:
		return drained, true
	case <-time.After(d):
		return false, false
	}
}

func TestDemoteCancelsRequestsThatWatchTheirContext(t *testing.T) {
	g := NewGate("pod-a", "v")
	g.SetDrainTimeout(500 * time.Millisecond)
	started, ended := make(chan struct{}), make(chan struct{})
	g.Promote(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done() // a log follow: runs until the client or the server stops it
		close(ended)
	}))
	srv := httptest.NewServer(g)
	defer srv.Close()
	go func() { _, _ = http.Get(srv.URL + "/api/v1/pods/ns/p/logs") }()
	<-started

	drained, returned := demoteWithin(t, g, 3*time.Second)
	if !returned {
		t.Fatal("Demote is stuck behind a request that was still running")
	}
	if !drained {
		t.Fatal("the request watched its context, so it should have drained")
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("the handler's context was never cancelled")
	}
}

// A websocket handler is hijacked and blocks reading its own connection; it does
// not look at the request context. Demote must close the connection.
func TestDemoteClosesHijackedSessions(t *testing.T) {
	g := NewGate("pod-a", "v")
	g.SetDrainTimeout(200 * time.Millisecond)
	started, ended := make(chan struct{}), make(chan struct{})
	g.Promote(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer conn.Close()
		close(started)
		buf := make([]byte, 1)
		_, _ = conn.Read(buf) // a session: blocks until the connection closes
		close(ended)
	}))
	srv := httptest.NewServer(g)
	defer srv.Close()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("GET /api/v1/pods/ns/p/exec HTTP/1.1\r\nHost: x\r\n\r\n"))
	<-started

	drained, returned := demoteWithin(t, g, 3*time.Second)
	if !returned {
		t.Fatal("Demote is stuck behind an open session")
	}
	if !drained {
		t.Fatal("the hijacked connection was not closed, so the session never ended")
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("the session is still running after Demote")
	}
}

// A handler that ignores everything must not hold failover forever either.
func TestDemoteGivesUpOnAHandlerThatNeverReturns(t *testing.T) {
	g := NewGate("pod-a", "v")
	g.SetDrainTimeout(100 * time.Millisecond)
	started, release := make(chan struct{}), make(chan struct{})
	g.Promote(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
	}))
	srv := httptest.NewServer(g)
	defer srv.Close()
	defer close(release) // runs first, so srv.Close does not wait on the stuck handler
	go func() { _, _ = http.Get(srv.URL + "/x") }()
	<-started

	drained, returned := demoteWithin(t, g, 3*time.Second)
	if !returned {
		t.Fatal("Demote waits forever for a handler that never returns")
	}
	if drained {
		t.Fatal("reported a clean drain while a handler was still running")
	}
	if g.IsLeader() {
		t.Fatal("still a leader")
	}
}

func TestDemoteReturnsAtOnceWhenNothingIsInFlight(t *testing.T) {
	g := NewGate("pod-a", "v")
	g.Promote(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	srv := httptest.NewServer(g)
	defer srv.Close()
	if resp, err := http.Get(srv.URL + "/x"); err != nil || resp.StatusCode != 204 {
		t.Fatalf("request: %v", err)
	}
	if drained, returned := demoteWithin(t, g, time.Second); !returned || !drained {
		t.Fatalf("drained=%v returned=%v, want an immediate clean drain", drained, returned)
	}
}

// Server-sent events need Flush through the gate's response wrapper.
func TestGateKeepsFlushWorkingForStreamingHandlers(t *testing.T) {
	g := NewGate("pod-a", "v")
	g.Promote(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := w.(http.Flusher)
		if !ok {
			t.Error("the gate's writer lost http.Flusher")
			return
		}
		_, _ = w.Write([]byte("data: hi\n\n"))
		f.Flush()
	}))
	srv := httptest.NewServer(g)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "data: hi") {
		t.Fatalf("body = %q", b)
	}
}

// A handler that hijacks only after Demote has already looked for connections to
// close (it was busy past the first drain window) must not keep a session on a
// demoted leader: the connection is closed as soon as it is hijacked.
func TestHijackAfterDemoteClosesTheConnection(t *testing.T) {
	g := NewGate("pod-a", "v")
	g.SetDrainTimeout(100 * time.Millisecond)
	ended := make(chan struct{})
	g.Promote(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		time.Sleep(500 * time.Millisecond) // past both drain windows
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			close(ended)
			return
		}
		defer conn.Close()
		buf := make([]byte, 1)
		_, _ = conn.Read(buf)
		close(ended)
	}))
	srv := httptest.NewServer(g)
	defer srv.Close()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("GET /api/v1/pods/ns/p/exec HTTP/1.1\r\nHost: x\r\n\r\n"))
	time.Sleep(50 * time.Millisecond) // let the request become a flight
	if _, returned := demoteWithin(t, g, 3*time.Second); !returned {
		t.Fatal("Demote is stuck")
	}
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("a session hijacked after Demote is still open on a demoted leader")
	}
}
