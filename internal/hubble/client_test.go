// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package hubble

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	observerpb "github.com/cilium/cilium/api/v1/observer"
	"github.com/cilium/cilium/pkg/hubble/k8s"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// fakeRelay serves the observer API and filters flows the way a relay does:
// whitelist entries are ORed, the fields of one entry are ANDed, and pod
// names are parsed with Hubble's own parser.
type fakeRelay struct {
	observerpb.UnimplementedObserverServer
	flows []*flowpb.Flow
	hang  bool // after the flows, keep the stream open until the client gives up
}

func podMatches(filters []string, e *flowpb.Endpoint) bool {
	if len(filters) == 0 {
		return true
	}
	return slices.ContainsFunc(filters, func(name string) bool {
		ns, prefix := k8s.ParseNamespaceName(name)
		return strings.HasPrefix(e.GetPodName(), prefix) && (ns == "" || ns == e.GetNamespace())
	})
}

func relayAllows(whitelist []*flowpb.FlowFilter, fl *flowpb.Flow) bool {
	if len(whitelist) == 0 {
		return true
	}
	return slices.ContainsFunc(whitelist, func(w *flowpb.FlowFilter) bool {
		return podMatches(w.SourcePod, fl.Source) && podMatches(w.DestinationPod, fl.Destination) &&
			(len(w.Verdict) == 0 || slices.Contains(w.Verdict, fl.Verdict))
	})
}

func (f *fakeRelay) ServerStatus(context.Context, *observerpb.ServerStatusRequest) (*observerpb.ServerStatusResponse, error) {
	return &observerpb.ServerStatusResponse{NumFlows: 7, NumConnectedNodes: wrapperspb.UInt32(3)}, nil
}

func (f *fakeRelay) GetFlows(req *observerpb.GetFlowsRequest, out observerpb.Observer_GetFlowsServer) error {
	for _, fl := range f.flows {
		if !relayAllows(req.Whitelist, fl) {
			continue
		}
		if err := out.Send(&observerpb.GetFlowsResponse{ResponseTypes: &observerpb.GetFlowsResponse_Flow{Flow: fl}}); err != nil {
			return err
		}
	}
	if f.hang {
		<-out.Context().Done()
		return out.Context().Err()
	}
	return nil
}

func serveRelay(t *testing.T, f *fakeRelay, opts ...grpc.ServerOption) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer(opts...)
	observerpb.RegisterObserverServer(s, f)
	go func() { _ = s.Serve(l) }()
	t.Cleanup(s.Stop)
	return l.Addr().String()
}

func clientFor(t *testing.T, addr string, env map[string]string) (*Client, error) {
	t.Helper()
	for _, k := range []string{"NETRA_HUBBLE_ENABLED", "NETRA_HUBBLE_CA", "NETRA_HUBBLE_CERT", "NETRA_HUBBLE_KEY", "NETRA_HUBBLE_SERVER_NAME"} {
		t.Setenv(k, env[k])
	}
	t.Setenv("NETRA_HUBBLE_ADDR", addr)
	return NewFromEnvironment()
}

func flow(ns, pod string, verdict flowpb.Verdict) *flowpb.Flow {
	return &flowpb.Flow{Verdict: verdict, Source: &flowpb.Endpoint{Namespace: ns, PodName: pod}, Destination: &flowpb.Endpoint{Namespace: "kube-system", PodName: "coredns-1"}}
}

func collectPods(t *testing.T, c *Client, f Filter) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var got []string
	err := c.Stream(ctx, 100, false, f, func(b []byte) error {
		if !MatchFlowJSON(b, f) {
			return nil
		}
		var m struct {
			Source struct {
				Namespace string `json:"namespace"`
				PodName   string `json:"podName"`
			} `json:"source"`
		}
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
		got = append(got, m.Source.Namespace+"/"+m.Source.PodName)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	return got
}

func TestStreamFiltersAsRelayAndMatcherAgree(t *testing.T) {
	addr := serveRelay(t, &fakeRelay{flows: []*flowpb.Flow{
		flow("default", "web-1", flowpb.Verdict_FORWARDED),
		flow("shop", "web-2", flowpb.Verdict_DROPPED),
		flow("shop", "db-0", flowpb.Verdict_FORWARDED),
	}})
	c, err := clientFor(t, addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		filter Filter
		want   []string
	}{
		{"pod only, every namespace", Filter{Pod: "web"}, []string{"default/web-1", "shop/web-2"}},
		{"namespace only", Filter{Namespace: "shop"}, []string{"shop/db-0", "shop/web-2"}},
		{"namespace and pod", Filter{Namespace: "shop", Pod: "web"}, []string{"shop/web-2"}},
		{"verdict", Filter{Verdict: "dropped"}, []string{"shop/web-2"}},
		{"none", Filter{}, []string{"default/web-1", "shop/db-0", "shop/web-2"}},
	} {
		if got := collectPods(t, c, tc.filter); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestStreamEndedByContextMatchesContextError(t *testing.T) {
	addr := serveRelay(t, &fakeRelay{hang: true, flows: []*flowpb.Flow{flow("a", "p", flowpb.Verdict_FORWARDED)}})
	c, err := clientFor(t, addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	err = c.Stream(ctx, 10, true, Filter{}, func([]byte) error { return nil })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline: got %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	err = c.Stream(ctx, 10, true, Filter{}, func([]byte) error { cancel(); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: got %v", err)
	}
}

func TestStreamStopsOnCallbackError(t *testing.T) {
	addr := serveRelay(t, &fakeRelay{flows: []*flowpb.Flow{flow("a", "p", flowpb.Verdict_FORWARDED), flow("a", "q", flowpb.Verdict_FORWARDED)}})
	c, err := clientFor(t, addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop, n := errors.New("stop"), 0
	err = c.Stream(context.Background(), 10, false, Filter{}, func([]byte) error { n++; return stop })
	if !errors.Is(err, stop) || n != 1 {
		t.Fatalf("err=%v callbacks=%d", err, n)
	}
}

func TestStatus(t *testing.T) {
	c, err := clientFor(t, serveRelay(t, &fakeRelay{}), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m := got.(map[string]any)
	if m["numFlows"] != "7" || m["numConnectedNodes"] != float64(3) {
		t.Fatalf("status %v", m)
	}
}

func TestDisabled(t *testing.T) {
	c, err := clientFor(t, "127.0.0.1:1", map[string]string{"NETRA_HUBBLE_ENABLED": "FALSE"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Status(context.Background()); err != nil || got.(map[string]any)["enabled"] != false {
		t.Fatalf("status %v %v", got, err)
	}
	if err := c.Stream(context.Background(), 1, false, Filter{}, nil); err == nil {
		t.Fatal("a disabled client must not stream")
	}
}

// selfSigned writes a certificate for name and returns it with its PEM paths.
func selfSigned(t *testing.T, name string) (tls.Certificate, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(cp, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, cp, kp
}

func TestMutualTLS(t *testing.T) {
	serverPair, serverCA, _ := selfSigned(t, "relay.test")
	clientPair, clientCert, clientKey := selfSigned(t, "netrad")
	_, otherCA, _ := selfSigned(t, "relay.test")
	leaf, err := x509.ParseCertificate(clientPair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	addr := serveRelay(t, &fakeRelay{}, grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{serverPair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12,
	})))
	status := func(env map[string]string) error {
		c, err := clientFor(t, addr, env)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Status(context.Background())
		return err
	}
	ok := map[string]string{"NETRA_HUBBLE_CA": serverCA, "NETRA_HUBBLE_CERT": clientCert, "NETRA_HUBBLE_KEY": clientKey, "NETRA_HUBBLE_SERVER_NAME": "relay.test"}
	if err := status(ok); err != nil {
		t.Fatalf("valid certificates: %v", err)
	}
	for name, env := range map[string]map[string]string{
		"untrusted relay": {"NETRA_HUBBLE_CA": otherCA, "NETRA_HUBBLE_CERT": clientCert, "NETRA_HUBBLE_KEY": clientKey, "NETRA_HUBBLE_SERVER_NAME": "relay.test"},
		"wrong name":      {"NETRA_HUBBLE_CA": serverCA, "NETRA_HUBBLE_CERT": clientCert, "NETRA_HUBBLE_KEY": clientKey, "NETRA_HUBBLE_SERVER_NAME": "other.test"},
		"no client cert":  {"NETRA_HUBBLE_CA": serverCA, "NETRA_HUBBLE_SERVER_NAME": "relay.test"},
		"plaintext":       {},
	} {
		if err := status(env); err == nil {
			t.Errorf("%s: connected", name)
		}
	}
}

func TestBadTLSSettingsAreRefused(t *testing.T) {
	_, cert, _ := selfSigned(t, "x")
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, env := range map[string]map[string]string{
		"missing CA file":  {"NETRA_HUBBLE_CA": empty + ".none"},
		"CA without certs": {"NETRA_HUBBLE_CA": empty},
		"cert without key": {"NETRA_HUBBLE_CERT": cert},
	} {
		if _, err := clientFor(t, "127.0.0.1:1", env); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExplain(t *testing.T) {
	out := Explain([]byte(`{"verdict":"DROPPED","dropReasonDesc":"POLICY_DENIED"}`))
	if out["verdict"] != "DROPPED" || out["dropReason"] != "POLICY_DENIED" {
		t.Fatalf("%v", out)
	}
}
