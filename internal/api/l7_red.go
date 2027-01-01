// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/zyvorai/netra/internal/l7sample"
	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/workloadobs"
)

// l7REDRow is one service's rate, errors and duration across nodes.
type l7REDRow struct {
	Namespace string `json:"namespace,omitempty"`
	// Workload is "Kind/Name", "Pod/name" for a bare pod, or "" for traffic with
	// no resolved workload.
	Workload string `json:"workload,omitempty"`
	Protocol string `json:"protocol"`
	Port     uint16 `json:"port"`
	Role     string `json:"role"`

	// Sampled counts over each node's window.
	Requests     uint64 `json:"sampledRequests"`
	Responses    uint64 `json:"sampledResponses"`
	Errors       uint64 `json:"sampledErrors"`
	ServerErrors uint64 `json:"sampledServerErrors"`

	// SampledRate is requests per second actually seen (a floor). EstimatedRate
	// scales each node by its node-wide sampling factor.
	SampledRate   float64 `json:"sampledRatePerSec"`
	EstimatedRate float64 `json:"estimatedRatePerSec"`
	ErrorRatio    float64 `json:"errorRatio"`

	LatencySamples uint64  `json:"latencySamples"`
	P50MS          float64 `json:"p50Ms,omitempty"`
	P95MS          float64 `json:"p95Ms,omitempty"`
	P99MS          float64 `json:"p99Ms,omitempty"`

	// Partial names why this row's numbers are incomplete.
	Partial []string `json:"partial,omitempty"`

	latency []uint64
	sampled bool // some node sampled less than everything
}

type l7REDView struct {
	Reporting    int        `json:"nodesReporting"`
	NotReporting int        `json:"nodesNotReporting"`
	Dropped      uint64     `json:"dropped,omitempty"`
	Services     []l7REDRow `json:"services"`
	Limitations  []string   `json:"limitations"`
}

var l7REDLimitations = []string{
	"Built from samples: at most one segment per connection and direction per NETRA_L7_SAMPLE_GAP. Sampled counts are a floor; the estimated rate applies one node-wide factor, so a quiet service is over-estimated and a busy one under-estimated.",
	"Plaintext only. Traffic inside TLS does not appear here, so a service missing or showing few requests is not necessarily idle. The OpenSSL sampler (/api/v1/l7/tls) is not broken down per service.",
	"Latency is the time from a sampled request segment to the next response segment on that connection (first response byte, not completion), only when the pair is unambiguous. Pipelined or multiplexed traffic other than HTTP/2 can be mispaired. Percentiles are histogram bucket upper bounds.",
	"Only the configured ports (NETRA_L7_SAMPLE_PORTS). Kafka responses are not classified, so Kafka has no errors or latency. HTTP errors are status 400 and above; sampledServerErrors counts 5xx and non-OK gRPC.",
	"Counts cover a sliding window of at most five minutes per node. No payloads are stored or reported, and no trace context is read or propagated.",
}

// buildL7RED merges the fresh agents' per-service rows. role and protocol filter
// when non-empty.
func buildL7RED(agents []models.AgentStatus, role, protocol string) l7REDView {
	v := l7REDView{Services: []l7REDRow{}, Limitations: l7REDLimitations}
	type key struct {
		ns, workload, proto, role string
		port                      uint16
	}
	rows := map[key]*l7REDRow{}
	for _, a := range agents {
		if a.Stale {
			continue
		}
		q := a.L7Sample
		if q == nil || !q.Attached {
			v.NotReporting++
			continue
		}
		v.Reporting++
		v.Dropped += q.ServicesDropped
		window := q.WindowSeconds
		if window < 1 {
			window = 1
		}
		scale := q.ScaleFactor
		if scale < 1 {
			scale = 1
		}
		for _, s := range q.Services {
			if (role != "" && s.Role != role) || (protocol != "" && s.Protocol != protocol) {
				continue
			}
			k := key{ns: s.Namespace, proto: s.Protocol, role: s.Role, port: s.Port}
			if s.WorkloadName != "" {
				kind, name := workloadobs.CanonicalOwner(s.WorkloadKind, s.WorkloadName)
				k.workload = kind + "/" + name
			} else if s.Pod != "" {
				k.workload = "Pod/" + s.Pod
			}
			r := rows[k]
			if r == nil {
				r = &l7REDRow{Namespace: k.ns, Workload: k.workload, Protocol: k.proto, Port: k.port, Role: k.role, latency: make([]uint64, len(l7sample.LatencyBoundsUS)+1)}
				rows[k] = r
			}
			r.Requests += s.Requests
			r.Responses += s.Responses
			r.Errors += s.Errors
			r.ServerErrors += s.ServerErrors
			r.SampledRate += float64(s.Requests) / window
			r.EstimatedRate += float64(s.Requests) * scale / window
			r.sampled = r.sampled || scale > 1
			// An agent's bucket list of another length is from another build.
			if len(s.LatencyBuckets) == len(r.latency) {
				for i, n := range s.LatencyBuckets {
					r.latency[i] += n
				}
			}
		}
	}
	for _, r := range rows {
		if r.Responses > 0 {
			r.ErrorRatio = float64(r.Errors) / float64(r.Responses)
		}
		for _, n := range r.latency {
			r.LatencySamples += n
		}
		if r.LatencySamples > 0 {
			r.P50MS = quantileMS(r.latency, r.LatencySamples, 0.50)
			r.P95MS = quantileMS(r.latency, r.LatencySamples, 0.95)
			r.P99MS = quantileMS(r.latency, r.LatencySamples, 0.99)
		}
		if r.sampled {
			r.Partial = append(r.Partial, "sampled")
		}
		if r.Protocol == "kafka" {
			r.Partial = append(r.Partial, "responses_not_classified")
		} else if r.LatencySamples == 0 {
			r.Partial = append(r.Partial, "no_paired_latency")
		}
		v.Services = append(v.Services, *r)
	}
	sort.Slice(v.Services, func(i, j int) bool {
		a, b := v.Services[i], v.Services[j]
		if a.EstimatedRate != b.EstimatedRate {
			return a.EstimatedRate > b.EstimatedRate
		}
		return a.Namespace+"/"+a.Workload+"/"+a.Protocol+"/"+a.Role+strconv.Itoa(int(a.Port)) < b.Namespace+"/"+b.Workload+"/"+b.Protocol+"/"+b.Role+strconv.Itoa(int(b.Port))
	})
	return v
}

// quantileMS returns the upper bound of the bucket holding quantile q. The
// overflow bucket reports the largest bound.
func quantileMS(buckets []uint64, total uint64, q float64) float64 {
	want := uint64(q*float64(total) + 0.999999)
	var seen uint64
	for i, n := range buckets {
		if seen += n; seen >= want && i < len(l7sample.LatencyBoundsUS) {
			return float64(l7sample.LatencyBoundsUS[i]) / 1000
		}
	}
	return float64(l7sample.LatencyBoundsUS[len(l7sample.LatencyBoundsUS)-1]) / 1000
}

// l7RED serves GET /api/v1/l7/red?role=served|issued|all&namespace=&protocol=&node=&limit=.
func (s *Server) l7RED(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	role := q.Get("role")
	switch role {
	case "":
		role = l7sample.RoleServed
	case "all":
		role = ""
	case l7sample.RoleServed, l7sample.RoleIssued:
	default:
		http.Error(w, "role must be served, issued or all", http.StatusBadRequest)
		return
	}
	agents := s.store.AgentStatuses(time.Now(), s.agentStaleAfter)
	if node := q.Get("node"); node != "" {
		kept := agents[:0:0]
		for _, a := range agents {
			if a.Node == node {
				kept = append(kept, a)
			}
		}
		agents = kept
	}
	v := buildL7RED(agents, role, q.Get("protocol"))
	ns := q.Get("namespace")
	v.Services = inScope(r, v.Services, func(x l7REDRow) string { return x.Namespace })
	if ns != "" {
		kept := v.Services[:0:0]
		for _, x := range v.Services {
			if x.Namespace == ns {
				kept = append(kept, x)
			}
		}
		v.Services = kept
	}
	limit := 200
	if n := queryInt(q, "limit", 200); n >= 1 && n <= 1000 {
		limit = int(n)
	}
	if len(v.Services) > limit {
		v.Services = v.Services[:limit]
	}
	if v.Services == nil {
		v.Services = []l7REDRow{}
	}
	writeJSON(w, http.StatusOK, v)
}

// writeL7REDMetrics adds per-service RED gauges to /metrics. They name
// workloads, so they are written only with per-workload series enabled
// (NETRA_METRICS_WORKLOAD_LABELS) and at most max services, busiest first; the
// rest are counted, not named.
func writeL7REDMetrics(w http.ResponseWriter, agents []models.AgentStatus, max int) {
	v := buildL7RED(agents, "", "")
	if v.Reporting == 0 {
		return
	}
	rows := v.Services
	var other int
	if len(rows) > max {
		other, rows = len(rows)-max, rows[:max]
	}
	metricGauge(w, "netra_service_red_services_omitted", "Services left out of the per-service RED series by the cap (NETRA_METRICS_WORKLOAD_MAX).", float64(other))
	labels := func(x l7REDRow) string {
		return fmt.Sprintf("namespace=\"%s\",workload=\"%s\",protocol=\"%s\",port=\"%d\",role=\"%s\"", promLabel(x.Namespace), promLabel(x.Workload), promLabel(x.Protocol), x.Port, promLabel(x.Role))
	}
	family := func(name, help string, value func(l7REDRow) (float64, bool)) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
		for _, x := range rows {
			if f, ok := value(x); ok {
				fmt.Fprintf(w, "%s{%s} %g\n", name, labels(x), f)
			}
		}
	}
	family("netra_service_red_sampled_request_rate", "Sampled requests per second over the window; a floor, plaintext only.", func(x l7REDRow) (float64, bool) { return x.SampledRate, true })
	family("netra_service_red_estimated_request_rate", "Sampled rate scaled by the node sampling factor.", func(x l7REDRow) (float64, bool) { return x.EstimatedRate, true })
	family("netra_service_red_error_ratio", "Error responses divided by sampled responses.", func(x l7REDRow) (float64, bool) { return x.ErrorRatio, x.Responses > 0 })
	for _, p := range []struct {
		name  string
		value func(l7REDRow) float64
	}{
		{"p50", func(x l7REDRow) float64 { return x.P50MS }},
		{"p95", func(x l7REDRow) float64 { return x.P95MS }},
		{"p99", func(x l7REDRow) float64 { return x.P99MS }},
	} {
		family("netra_service_red_latency_"+p.name+"_seconds", "Time to first response over paired samples (histogram upper bound).", func(x l7REDRow) (float64, bool) { return p.value(x) / 1000, x.LatencySamples > 0 })
	}
}
