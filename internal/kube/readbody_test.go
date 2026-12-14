package kube

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A response cut off mid-body must be an error: callers parse the bytes as the
// live policy, and a silently truncated body is not that.
func TestDoReportsTruncatedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte(`{"kind":"Cilium`))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))
	defer srv.Close()
	c := NewForTesting(srv.URL, srv.Client())
	if _, err := c.do(context.Background(), "GET", "/x", nil, ""); err == nil {
		t.Fatal("do returned a truncated body as success")
	}
	if _, _, err := c.GetPolicy(context.Background(), "ns", "p"); err == nil {
		t.Fatal("GetPolicy returned a truncated body as success")
	}
	if _, _, err := c.doRaw(context.Background(), "GET", "/x", nil, ""); err == nil {
		t.Fatal("doRaw returned a truncated body as success")
	}
}

// A body over the cap must fail loudly instead of being cut and parsed.
func TestDoRejectsOversizedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", 9<<20)))
	}))
	defer srv.Close()
	c := NewForTesting(srv.URL, srv.Client())
	if _, err := c.do(context.Background(), "GET", "/x", nil, ""); err == nil {
		t.Fatal("do accepted a body over the size cap")
	}
}
