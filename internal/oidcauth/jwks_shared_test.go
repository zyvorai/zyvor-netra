// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package oidcauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The leader's request context must not govern the shared fetch: if the
// leader's caller gives up, waiters still need the keys.
func TestJWKSLeaderCancelDoesNotFailWaiters(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := func(n []byte) string { return base64.RawURLEncoding.EncodeToString(n) }
	x, y := priv.X.FillBytes(make([]byte, 32)), priv.Y.FillBytes(make([]byte, 32))
	started, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "kid": "k1", "x": b(x), "y": b(y)}}})
	}))
	defer srv.Close()
	c := &jwksCache{issuer: "iss", jwksURL: srv.URL, insecure: true, client: srv.Client(), log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		ttl: time.Hour, minRefresh: time.Hour, now: time.Now}

	leaderCtx, cancel := context.WithCancel(context.Background())
	go func() { _, _ = c.lookup(leaderCtx, "k1", "ES256") }()
	<-started
	res := make(chan error, 1)
	go func() {
		_, err := c.lookup(context.Background(), "k1", "ES256")
		res <- err
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	time.Sleep(100 * time.Millisecond)
	close(release)
	select {
	case err := <-res:
		if err != nil {
			t.Fatalf("waiter failed because the leader's context was cancelled: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiter hung")
	}
}
