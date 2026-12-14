// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	observerpb "github.com/cilium/cilium/api/v1/observer"
	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
	"google.golang.org/grpc"

	"github.com/zyvorai/netra/internal/hubble"
	"github.com/zyvorai/netra/internal/metricstream"
	"github.com/zyvorai/netra/internal/oidcauth"
	"github.com/zyvorai/netra/internal/store"
)

func expiryServer(t *testing.T) (*Server, *idp) {
	t.Helper()
	t.Setenv("NETRA_API_KEY", testAPIKey)
	t.Setenv("NETRA_AGENT_KEY", "agent-key")
	idp := newIDP(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(log, nil, nil, store.New())
	v, err := oidcauth.New(oidcauth.Config{Issuer: idp.URL, Audience: testAud, AllowInsecureHTTP: true, Logger: log, ClockSkew: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	srv.WithOIDC(v)
	return srv, idp
}

// The metrics WebSocket is a long-lived session like the capture viewer: it
// must end when the OIDC token that opened it expires.
func TestMetricsStreamClosesWhenTheOIDCTokenExpires(t *testing.T) {
	srv, idp := expiryServer(t)
	hub, err := metricstream.OpenHub(metricstream.HubOptions{})
	if err != nil {
		t.Fatal(err)
	}
	srv.WithMetrics(hub)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	tok := idp.token(t, func(c jwt.MapClaims) {
		c["exp"] = time.Now().Add(1 * time.Second).Unix()
		c["roles"] = []string{"viewer"}
	})
	c, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http")+"/api/v1/metrics/stream", http.Header{"Authorization": {"Bearer " + tok}})
	if err != nil {
		code := 0
		if resp != nil {
			code = resp.StatusCode
		}
		t.Fatalf("dial: %v (HTTP %d)", err, code)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
	_, _, err = c.ReadMessage()
	var ce *websocket.CloseError
	if !errors.As(err, &ce) || ce.Code != websocket.ClosePolicyViolation {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("metrics stream stayed open after the token expired")
		}
		t.Fatalf("read returned %v, want a policy-violation close frame", err)
	}
}

type blockingObserver struct {
	observerpb.UnimplementedObserverServer
}

func (blockingObserver) GetFlows(_ *observerpb.GetFlowsRequest, s grpc.ServerStreamingServer[observerpb.GetFlowsResponse]) error {
	<-s.Context().Done()
	return s.Context().Err()
}

// The flow SSE stream must also end when the token expires.
func TestFlowStreamEndsWhenTheOIDCTokenExpires(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	observerpb.RegisterObserverServer(gs, blockingObserver{})
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()
	t.Setenv("NETRA_HUBBLE_ENABLED", "true")
	t.Setenv("NETRA_HUBBLE_ADDR", lis.Addr().String())
	srv, idp := expiryServer(t)
	hc, err := hubble.NewFromEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	srv.hubble = hc
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	tok := idp.token(t, func(c jwt.MapClaims) {
		c["exp"] = time.Now().Add(1 * time.Second).Unix()
		c["roles"] = []string{"viewer"}
	})
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/flows/stream", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	done := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, resp.Body); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("flow stream stayed open after the token expired")
	}
}
