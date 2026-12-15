package api

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/metricstream"
	"github.com/zyvorai/netra/internal/mtls"
)

// With NETRA_AGENT_MTLS_BIND_NODE on, the metrics ingest route must hold an
// agent to the node its certificate names, as the report and capture routes do.
func TestBindNodeAppliesToMetricsIngest(t *testing.T) {
	t.Setenv("NETRA_AGENT_MTLS_BIND_NODE", "true")
	e := newMTLSEnv(t, "required")
	hub, err := metricstream.OpenHub(metricstream.HubOptions{})
	if err != nil {
		t.Fatal(err)
	}
	e.s.WithMetrics(hub)
	p := e.ca.ClientNode(t, "worker-a")
	cfg, err := mtls.ClientConfig(e.ca.CAFile, p.CertFile, p.KeyFile, false)
	if err != nil {
		t.Fatal(err)
	}
	post := func(node string) int {
		body, err := metricstream.Encode(cpuBatch(node, 1, 3))
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/agents/metrics", bytes.NewReader(body))
		req.Header.Set("Content-Encoding", "gzip")
		req.Header.Set("X-Netra-Agent-Key", "agent-key")
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code := post("other-node"); code != 403 {
		t.Fatalf("metrics for another node: %d want 403", code)
	}
	if hub.DB("other-node") != nil {
		t.Fatal("a batch for a node the certificate does not name was stored")
	}
	if code := post("worker-a"); code != 200 {
		t.Fatalf("metrics for own node: %d want 200", code)
	}
}
