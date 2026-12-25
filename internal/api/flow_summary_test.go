// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	observerpb "github.com/cilium/cilium/api/v1/observer"
	"github.com/zyvorai/netra/internal/hubble"
	"github.com/zyvorai/netra/internal/store"
	"google.golang.org/grpc"
)

type slowRelay struct {
	observerpb.UnimplementedObserverServer
	send int
}

func (s slowRelay) GetFlows(_ *observerpb.GetFlowsRequest, out observerpb.Observer_GetFlowsServer) error {
	for range s.send {
		fl := &flowpb.Flow{Verdict: flowpb.Verdict_FORWARDED}
		if err := out.Send(&observerpb.GetFlowsResponse{ResponseTypes: &observerpb.GetFlowsResponse_Flow{Flow: fl}}); err != nil {
			return err
		}
	}
	<-out.Context().Done()
	return out.Context().Err()
}

// A relay that stalls after some flows gives a partial summary; one that
// stalls before any is an error, not an empty cluster.
func TestFlowSummaryWithAStalledRelay(t *testing.T) {
	for _, tc := range []struct{ send, want int }{{3, 200}, {0, 502}} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		gs := grpc.NewServer()
		observerpb.RegisterObserverServer(gs, slowRelay{send: tc.send})
		go func() { _ = gs.Serve(l) }()
		defer gs.Stop()
		t.Setenv("NETRA_HUBBLE_ADDR", l.Addr().String())
		t.Setenv("NETRA_API_KEY", "")
		hc, err := hubble.NewFromEnvironment()
		if err != nil {
			t.Fatal(err)
		}
		h := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, hc, store.New()).Handler()
		// The handler's own limit is 8s; the request context shortens it.
		ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/flows/summary", nil).WithContext(ctx))
		cancel()
		if rr.Code != tc.want {
			t.Errorf("relay sent %d flows: status %d, want %d: %s", tc.send, rr.Code, tc.want, strings.TrimSpace(rr.Body.String()))
		}
	}
}
