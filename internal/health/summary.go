// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package health

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/zyvorai/netra/internal/bpfattachdiag"
	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/netlinkdiag"
)

// now is the clock netlink findings are evaluated against; a variable so tests
// can pin it.
var now = time.Now

// Build derives low-noise network health signals from exact node-agent maps.
// Thresholds are intentionally conservative heuristics, not statistical claims.
func Build(agents []models.AgentStatus, topN int) models.NetworkHealthResponse {
	if topN <= 0 {
		topN = 20
	}
	resp := models.NetworkHealthResponse{}
	var srttTotal, srttWeight uint64
	var dnsLatencyTotal, dnsResponses uint64
	for _, a := range agents {
		resp.TCP = append(resp.TCP, a.TCPHealth...)
		resp.DNS = append(resp.DNS, a.DNSHealth...)
		resp.Signals = append(resp.Signals, a.TCPSignals...)
		resp.UDP = append(resp.UDP, a.UDPFlowHealth...)
		for _, u := range a.UDPFlowHealth {
			resp.Summary.UDPFlows++
			resp.Summary.UDPPackets += u.Packets
			resp.Summary.UDPBytes += u.Bytes
		}
		resp.QUIC = append(resp.QUIC, a.QUICObserved...)
		for _, q := range a.QUICObserved {
			resp.Summary.QUICObservedFlows++
			resp.Summary.QUICLongHeaderPackets += q.LongHeaderPackets
		}
		for _, t := range a.TCPHealth {
			connections := t.ActiveEstablished + t.PassiveEstablished
			resp.Summary.TCPConnections += connections
			resp.Summary.TCPRetransmissions += t.Retransmissions
			resp.Summary.TCPRTOs += t.RTOs
			if t.SRTTUS > resp.Summary.MaxSRTTUS {
				resp.Summary.MaxSRTTUS = t.SRTTUS
			}
			weight := t.RTTSamples
			if weight == 0 && t.SRTTUS > 0 {
				weight = 1
			}
			srttTotal += t.SRTTUS * weight
			srttWeight += weight
		}
		for _, sig := range a.TCPSignals {
			resp.Summary.TCPResets += sig.RST
		}
		for _, c := range a.ConnectionAttempts {
			if c.Protocol == "TCP" {
				resp.Summary.ConnectionAttempts += c.Attempts
				if attempted, completed, ok := handshakes(c); ok {
					resp.Summary.EstimatedConnectFailures += attempted - completed
				}
			}
		}
		for _, d := range a.DNSHealth {
			resp.Summary.DNSQueries += d.Queries
			resp.Summary.DNSResponses += d.Responses
			resp.Summary.DNSFailures += d.Failures
			dnsLatencyTotal += d.TotalLatencyUS
			dnsResponses += d.Responses
			if d.MaxLatencyUS > resp.Summary.MaxDNSLatencyUS {
				resp.Summary.MaxDNSLatencyUS = d.MaxLatencyUS
			}
		}
	}
	if srttWeight > 0 {
		resp.Summary.AverageSRTTUS = srttTotal / srttWeight
	}
	if dnsResponses > 0 {
		resp.Summary.AverageDNSLatencyUS = dnsLatencyTotal / dnsResponses
	}
	resp.Summary.HealthScore = score(resp.Summary)

	sort.Slice(resp.TCP, func(i, j int) bool { return tcpScore(resp.TCP[i]) > tcpScore(resp.TCP[j]) })
	sort.Slice(resp.DNS, func(i, j int) bool { return dnsScore(resp.DNS[i]) > dnsScore(resp.DNS[j]) })
	sort.Slice(resp.UDP, func(i, j int) bool { return resp.UDP[i].Bytes > resp.UDP[j].Bytes })
	sort.Slice(resp.QUIC, func(i, j int) bool { return resp.QUIC[i].LongHeaderPackets > resp.QUIC[j].LongHeaderPackets })
	if len(resp.TCP) > topN {
		resp.TCP = resp.TCP[:topN]
	}
	if len(resp.DNS) > topN {
		resp.DNS = resp.DNS[:topN]
	}
	if len(resp.UDP) > topN {
		resp.UDP = resp.UDP[:topN]
	}
	if len(resp.QUIC) > topN {
		resp.QUIC = resp.QUIC[:topN]
	}

	resp.Summary.TopTCPProblems = append([]models.TCPHealthStat(nil), resp.TCP...)
	resp.Summary.TopDNSProblems = append([]models.DNSHealthStat(nil), resp.DNS...)
	resp.Summary.Anomalies = anomalies(agents)
	return resp
}

// handshakes returns how many connects of one endpoint Netra let through and how
// many of them completed. ok is false when the agent did not measure that.
// TCPHealth cannot answer this: it has one row per connection and each report
// carries only the 1000 least healthy ones.
func handshakes(c models.ConnectionAttemptStat) (attempted, completed uint64, ok bool) {
	if c.Established == nil || c.Blocked > c.Attempts {
		return 0, 0, false
	}
	attempted = c.Attempts - c.Blocked
	return attempted, min(*c.Established, attempted), true
}

// answeredNames lists, per workload, the DNS names that got at least one
// successful answer.
func answeredNames(rows []models.DNSHealthStat) map[uint64][]string {
	out := map[uint64][]string{}
	for _, d := range rows {
		if d.Responses > d.Failures {
			out[d.CgroupID] = append(out[d.CgroupID], strings.TrimSuffix(strings.ToLower(d.Name), "."))
		}
	}
	return out
}

// searchPathMiss reports a name that only failed because the resolver tried the
// pod's search suffixes first: it never succeeded, and it is a longer form of a
// name the same workload did resolve (google.com.ns.svc.cluster.local beside
// google.com).
func searchPathMiss(d models.DNSHealthStat, answered []string) bool {
	if d.Failures < d.Responses {
		return false
	}
	name := strings.TrimSuffix(strings.ToLower(d.Name), ".")
	for _, ok := range answered {
		// ok is the name asked for itself, or its own expansion by another suffix.
		asked, _, _ := strings.Cut(ok, ".svc.cluster.local")
		if asked != "" && strings.HasPrefix(name, asked+".") && name != ok && strings.HasSuffix(name, ".cluster.local") {
			return true
		}
	}
	return false
}

func tcpScore(t models.TCPHealthStat) uint64 {
	return t.RTOs*1_000_000 + t.Retransmissions*10_000 + t.SRTTUS
}

func dnsScore(d models.DNSHealthStat) uint64 {
	return d.Failures*1_000_000 + d.MaxLatencyUS
}

func subject(ns, pod, comm, remote string, port uint16) string {
	if ns != "" || pod != "" {
		if remote != "" {
			return fmt.Sprintf("%s/%s → %s:%d", ns, pod, remote, port)
		}
		return ns + "/" + pod
	}
	if comm != "" && remote != "" {
		return fmt.Sprintf("%s → %s:%d", comm, remote, port)
	}
	if remote != "" {
		return fmt.Sprintf("%s:%d", remote, port)
	}
	return "node traffic"
}

// sourceKeyFor computes an anomaly's SourceKey via the shared
// models.CanonicalSource scheme, falling back to "node:<node>" (matching
// internal/store's rate-sample convention for node-level entries) rather
// than the bare "node" CanonicalSource returns when nothing more specific
// is known — a health anomaly is always attributed to *some* reporting
// node, unlike a rate sample which can be genuinely node-less.
func sourceKeyFor(ns, pod, kind, workload string, cgroup uint64, node string) string {
	k := models.CanonicalSource(ns, pod, kind, workload, cgroup)
	if k == "node" && node != "" {
		return "node:" + node
	}
	return k
}

func score(s models.NetworkHealthSummary) int {
	score := 100
	if s.AverageSRTTUS >= 500000 {
		score -= 20
	} else if s.AverageSRTTUS >= 200000 {
		score -= 10
	}
	if s.TCPRTOs > 0 {
		score -= 10
	}
	if s.TCPConnections > 0 {
		r := float64(s.TCPRetransmissions) / float64(s.TCPConnections)
		if r >= .5 {
			score -= 20
		} else if r >= .1 {
			score -= 10
		} else if r > 0 {
			score -= 3
		}
	}
	if s.DNSResponses > 0 {
		r := float64(s.DNSFailures) / float64(s.DNSResponses)
		if r >= .2 {
			score -= 15
		} else if r >= .05 {
			score -= 7
		}
	}
	if s.ConnectionAttempts > 0 {
		r := float64(s.EstimatedConnectFailures) / float64(s.ConnectionAttempts)
		if r >= .5 {
			score -= 20
		} else if r >= .2 {
			score -= 10
		} else if r >= .05 {
			score -= 5
		}
	}
	if score < 0 {
		return 0
	}
	return score
}

func anomalies(agents []models.AgentStatus) []models.NetworkHealthAnomaly {
	out := make([]models.NetworkHealthAnomaly, 0, 32)
	for _, a := range agents {
		for _, t := range a.TCPHealth {
			sub := subject(t.Namespace, t.Pod, t.Comm, t.RemoteIP, t.RemotePort)
			key := sourceKeyFor(t.Namespace, t.Pod, t.WorkloadKind, t.WorkloadName, t.CgroupID, a.Node)
			if t.SRTTUS >= 750_000 {
				out = append(out, models.NetworkHealthAnomaly{Severity: "critical", Kind: "tcp-latency", Subject: sub, SourceKey: key, Message: "smoothed TCP RTT is above 750 ms", Value: float64(t.SRTTUS) / 1000})
			} else if t.SRTTUS >= 250_000 {
				out = append(out, models.NetworkHealthAnomaly{Severity: "warning", Kind: "tcp-latency", Subject: sub, SourceKey: key, Message: "smoothed TCP RTT is above 250 ms", Value: float64(t.SRTTUS) / 1000})
			}
			if t.RTOs > 0 {
				out = append(out, models.NetworkHealthAnomaly{Severity: "warning", Kind: "tcp-rto", Subject: sub, SourceKey: key, Message: fmt.Sprintf("%d TCP retransmission timeout callbacks observed", t.RTOs), Value: float64(t.RTOs)})
			}
			if t.Retransmissions >= 20 {
				out = append(out, models.NetworkHealthAnomaly{Severity: "warning", Kind: "tcp-retransmit", Subject: sub, SourceKey: key, Message: fmt.Sprintf("%d TCP retransmission callbacks observed", t.Retransmissions), Value: float64(t.Retransmissions)})
			}
		}
		for _, sig := range a.TCPSignals {
			if sig.Packets >= 100 && sig.RST >= 5 && sig.RST*100 >= sig.Packets*2 {
				out = append(out, models.NetworkHealthAnomaly{Severity: "warning", Kind: "tcp-reset", Subject: subject(sig.Namespace, sig.Pod, "", "", 0), SourceKey: sourceKeyFor(sig.Namespace, sig.Pod, sig.WorkloadKind, sig.WorkloadName, sig.CgroupID, a.Node), Message: fmt.Sprintf("RST flags are %.1f%% of observed TCP packets", float64(sig.RST)*100/float64(sig.Packets)), Value: float64(sig.RST)})
			}
		}
		answered := answeredNames(a.DNSHealth)
		for _, d := range a.DNSHealth {
			sub := subject(d.Namespace, d.Pod, "", d.Name, 53)
			key := sourceKeyFor(d.Namespace, d.Pod, d.WorkloadKind, d.WorkloadName, d.CgroupID, a.Node)
			if d.Responses >= 5 && d.Failures*100 >= d.Responses*10 && !searchPathMiss(d, answered[d.CgroupID]) {
				out = append(out, models.NetworkHealthAnomaly{Severity: "warning", Kind: "dns-failure", Subject: sub, SourceKey: key, Message: fmt.Sprintf("DNS error responses are %.1f%% of matched responses", float64(d.Failures)*100/float64(d.Responses)), Value: float64(d.Failures)})
			}
			avg := uint64(0)
			if d.Responses > 0 {
				avg = d.TotalLatencyUS / d.Responses
			}
			if avg >= 200_000 || d.MaxLatencyUS >= 1_000_000 {
				out = append(out, models.NetworkHealthAnomaly{Severity: "warning", Kind: "dns-latency", Subject: sub, SourceKey: key, Message: fmt.Sprintf("DNS latency avg %.1f ms, max %.1f ms", float64(avg)/1000, float64(d.MaxLatencyUS)/1000), Value: float64(avg) / 1000})
			}
		}
	}
	for _, a := range agents {
		attempts := map[uint64]uint64{}
		endpoints := map[uint64]map[string]struct{}{}
		labels := map[uint64]string{}
		sourceKeys := map[uint64]string{}
		measured := map[uint64]uint64{}
		established := map[uint64]uint64{}
		for _, t := range a.TCPHealth {
			labels[t.CgroupID] = subject(t.Namespace, t.Pod, t.Comm, "", 0)
			sourceKeys[t.CgroupID] = sourceKeyFor(t.Namespace, t.Pod, t.WorkloadKind, t.WorkloadName, t.CgroupID, a.Node)
		}
		for _, c := range a.ConnectionAttempts {
			if c.Protocol != "TCP" {
				continue
			}
			attempts[c.CgroupID] += c.Attempts
			if attempted, completed, ok := handshakes(c); ok {
				measured[c.CgroupID] += attempted
				established[c.CgroupID] += completed
			}
			if endpoints[c.CgroupID] == nil {
				endpoints[c.CgroupID] = map[string]struct{}{}
			}
			endpoints[c.CgroupID][fmt.Sprintf("%s:%d", c.RemoteIP, c.RemotePort)] = struct{}{}
			if labels[c.CgroupID] == "" {
				labels[c.CgroupID] = subject(c.Namespace, c.Pod, "", "", 0)
				sourceKeys[c.CgroupID] = sourceKeyFor(c.Namespace, c.Pod, c.WorkloadKind, c.WorkloadName, c.CgroupID, a.Node)
			}
		}
		if n := len(a.MissingMaps); n > 0 {
			out = append(out, models.NetworkHealthAnomaly{Severity: "warning", Kind: "bpf-maps-missing", Subject: a.Node, SourceKey: "node:" + a.Node, Message: fmt.Sprintf("agent BPF object is missing maps: %s — rebuild the agent image", strings.Join(a.MissingMaps, ",")), Value: float64(n)})
		}
		echo, unreach := uint64(0), uint64(0)
		for _, c := range a.ICMPTypes {
			if c.Name == "echo-request" {
				echo += c.Count
			}
			if c.Name == "dest-unreach" {
				unreach += c.Count
			}
		}
		for _, c := range a.ICMP6Types {
			if c.Name == "echo-request" {
				echo += c.Count
			}
			if c.Name == "dest-unreach" {
				unreach += c.Count
			}
		}
		if echo >= 10000 {
			out = append(out, models.NetworkHealthAnomaly{Severity: "warning", Kind: "icmp-echo", Subject: a.Node, SourceKey: "node:" + a.Node, Message: fmt.Sprintf("%d ICMP echo-request messages observed on this node (cumulative)", echo), Value: float64(echo)})
		}
		if unreach >= 1000 {
			out = append(out, models.NetworkHealthAnomaly{Severity: "warning", Kind: "icmp-unreach", Subject: a.Node, SourceKey: "node:" + a.Node, Message: fmt.Sprintf("%d ICMP destination-unreachable messages observed on this node (cumulative)", unreach), Value: float64(unreach)})
		}
		for cg, n := range attempts {
			if m := measured[cg]; m >= 20 && established[cg]*100 < m*50 {
				out = append(out, models.NetworkHealthAnomaly{Severity: "warning", Kind: "connect-failure", Subject: labels[cg], SourceKey: sourceKeys[cg], Message: fmt.Sprintf("%d TCP connect attempts but only %d active establishments observed; counters are cumulative and this is an estimate", m, established[cg]), Value: float64(m - established[cg])})
			}
			if n >= 50 && len(endpoints[cg]) >= 25 {
				out = append(out, models.NetworkHealthAnomaly{Severity: "warning", Kind: "connection-fanout", Subject: labels[cg], SourceKey: sourceKeys[cg], Message: fmt.Sprintf("%d TCP attempts across %d unique remote endpoints; investigate scanning or unexpected fan-out", n, len(endpoints[cg])), Value: float64(len(endpoints[cg]))})
			}
		}
	}
	// Host network changes (docs/netlink-recorder.md). Added before correlation so
	// a removed route and, say, ICMP unreachables on the same node correlate. They
	// carry no weight in the health score, which is driven by counters, but they
	// reach the alert poller, incidents, the AI brief and the SIEM export because
	// those all read this list.
	out = append(out, netlinkdiag.Anomalies(netlinkdiag.Build(agents, now(), netlinkdiag.DefaultWindow).Findings)...)
	// Netra hooks the agent believes it has but the kernel no longer shows
	// (docs/bpf-attachments.md): the same route into alerts, incidents, the AI
	// brief and SIEM.
	out = append(out, bpfattachdiag.Anomalies(bpfattachdiag.Build(agents, now()).Findings)...)
	out = correlateAnomalies(out)
	order := map[string]int{"critical": 3, "warning": 2, "info": 1}
	sort.SliceStable(out, func(i, j int) bool {
		if order[out[i].Severity] != order[out[j].Severity] {
			return order[out[i].Severity] > order[out[j].Severity]
		}
		return out[i].Value > out[j].Value
	})
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}
