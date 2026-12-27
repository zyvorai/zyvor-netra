// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package faultexplain puts the findings Netra already computes (network
// diagnostics, the tuning advisor and kernel drop attribution) into plain
// words: what is wrong, how we know, the likely cause and how sure we are, what
// to try, how to check it and how to undo it. It uses no model, adds no
// collector and runs nothing: commands are text for the operator.
package faultexplain

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/netdiag"
	"github.com/zyvorai/netra/internal/tuning"
)

// Confidence is how far the measurement supports the stated likely cause, not
// how sure we are that the measurement happened.
const (
	ConfidenceHigh   = "high"   // the measurement itself identifies the cause
	ConfidenceMedium = "medium" // the usual cause of this measurement; others are possible
	ConfidenceLow    = "low"    // the measurement shows a symptom only
)

// Timing says which period the evidence describes.
const (
	TimingWindow     = "window"      // counter change over the requested window
	TimingCurrent    = "current"     // a value read in the latest report
	TimingSinceStart = "since-start" // a running total: it may be old
)

const (
	noFixNote  = "No change is suggested: the measurement does not identify what to change. Run the check first."
	noUndoNote = "No undo command is available. Note the current state with the check command before changing anything."
)

// Explanation is one fault in plain words.
type Explanation struct {
	ID         string   `json:"id"`
	Source     string   `json:"source"` // netdiag | tuning | drops
	Node       string   `json:"node,omitempty"`
	Subject    string   `json:"subject,omitempty"`
	Severity   string   `json:"severity"`
	What       string   `json:"what"`
	HowWeKnow  []string `json:"howWeKnow"`
	Timing     string   `json:"timing"`
	Cause      string   `json:"likelyCause"`
	Confidence string   `json:"confidence"`
	Check      string   `json:"check,omitempty"`
	// Try is the command or setting to try. It is empty when the evidence
	// does not identify one; Note then says so.
	Try      string `json:"try,omitempty"`
	Persist  string `json:"persist,omitempty"`
	Verify   string `json:"verify,omitempty"`
	Undo     string `json:"undo,omitempty"`
	Tradeoff string `json:"tradeoff,omitempty"`
	Note     string `json:"note,omitempty"`

	// redacted is what may leave the controller: see Redacted.
	redacted Redacted
}

// Report is the answer for the cluster.
type Report struct {
	WindowSeconds float64       `json:"windowSeconds"`
	Explanations  []Explanation `json:"explanations"`
	// NotChecked names what was not evaluated. An empty Explanations with a
	// non-empty NotChecked does not mean the network is healthy.
	NotChecked  []string `json:"notChecked"`
	Limitations []string `json:"limitations"`

	// The fields below are filled by the API, not by Build.
	RewriteAvailable bool   `json:"rewriteAvailable"`
	Narrative        string `json:"narrative,omitempty"`
	NarrativeModel   string `json:"narrativeModel,omitempty"`
	NarrativeError   string `json:"narrativeError,omitempty"`
}

// Input is what Build reads. All of it is already computed elsewhere.
type Input struct {
	NetDiag netdiag.Report
	Tuning  tuning.Report
	Agents  []models.AgentStatus
	// Samples returns a node's stored counters in the window, oldest first.
	Samples func(node string) []models.TuningSample
}

// Build explains every finding in the input.
func Build(in Input) Report {
	r := Report{Explanations: []Explanation{}, NotChecked: []string{}, Limitations: []string{
		"Read-only: Netra runs none of these commands and changes nothing.",
		"Confidence describes the likely cause. High means the measurement identifies it; low means only a symptom was measured.",
		"Only the faults Netra's network diagnostics, tuning advisor and drop attribution look for are explained.",
		"Thresholds are starting points chosen by Netra, not measurements of your workload.",
	}}
	fromNetDiag(&r, in.NetDiag)
	fromTuning(&r, in.Tuning)
	fromDrops(&r, in)
	for _, a := range in.Agents {
		if a.Stale {
			r.NotChecked = append(r.NotChecked, a.Node+": the agent's report is stale, so nothing was evaluated")
			continue
		}
		if a.NetDiag == nil {
			r.NotChecked = append(r.NotChecked, a.Node+": the agent reports no network diagnostics (older or disabled)")
		}
		if a.Tuning == nil {
			r.NotChecked = append(r.NotChecked, a.Node+": the agent reports no tuning counters (older or disabled)")
		}
	}
	if len(in.Agents) == 0 {
		r.NotChecked = append(r.NotChecked, "no agent has reported")
	}
	sev := map[string]int{netdiag.SeverityCritical: 0, netdiag.SeverityWarning: 1}
	conf := map[string]int{ConfidenceHigh: 0, ConfidenceMedium: 1, ConfidenceLow: 2}
	sort.SliceStable(r.Explanations, func(i, j int) bool {
		a, b := r.Explanations[i], r.Explanations[j]
		if sev[a.Severity] != sev[b.Severity] {
			return sev[a.Severity] < sev[b.Severity]
		}
		if conf[a.Confidence] != conf[b.Confidence] {
			return conf[a.Confidence] < conf[b.Confidence]
		}
		return a.Node < b.Node
	})
	sort.Strings(r.NotChecked)
	r.NotChecked = slices.Compact(r.NotChecked)
	return r
}

func (r *Report) add(e Explanation) {
	if e.Try == "" && e.Note == "" {
		e.Note = noFixNote
	}
	if e.Try != "" && e.Undo == "" {
		e.Undo = noUndoNote
	}
	e.redacted.Severity, e.redacted.Confidence, e.redacted.Timing = e.Severity, e.Confidence, e.Timing
	r.Explanations = append(r.Explanations, e)
}

type rule struct {
	what       string // no identifiers: it may be sent to a model
	cause      string
	confidence string
	timing     string
}

// netdiagRules keeps a cause no stronger than the evidence netdiag collects.
var netdiagRules = map[string]rule{
	"link-flapping":             {"A network link keeps going down and up.", "Not identified. A cable, transceiver, switch port, NIC or energy-efficient Ethernet can each cause this.", ConfidenceLow, TimingWindow},
	"link-errors":               {"Frames are being damaged on a network link.", "A physical-layer fault: cable, transceiver, switch port or a duplex mismatch.", ConfidenceMedium, TimingWindow},
	"link-negotiation":          {"A network link negotiated a slow or half-duplex mode.", "The two ends are probably configured differently, or the cable or port cannot do better. This node only shows its own end.", ConfidenceLow, TimingCurrent},
	"bond-link-failures":        {"A member of a bonded interface keeps failing and recovering.", "Not identified. The member's link failed; the bond status does not say why.", ConfidenceLow, TimingWindow},
	"bond-member-down":          {"A bonded interface has a member that is down.", "Not identified. The member reports no link; the bond status does not say why.", ConfidenceLow, TimingCurrent},
	"bond-lacp-split":           {"Bond members joined different LACP groups, so only one group carries traffic.", "The switch ports are probably not in one LACP group, or their speeds differ.", ConfidenceMedium, TimingCurrent},
	"tunnel-mtu":                {"A tunnel interface's MTU leaves no room for its own headers.", "Full-size packets are too big for the underlay once encapsulated, unless routes over the tunnel set a smaller MTU (not checked).", ConfidenceMedium, TimingCurrent},
	"reassembly-failures":       {"Fragmented IP packets could not be put back together.", "Not identified. Fragments are lost, late or filtered somewhere.", ConfidenceLow, TimingWindow},
	"fragmentation-failures":    {"Packets were too big to send and could not be fragmented.", "A packet with Don't Fragment set was larger than the next hop's MTU. Which path is not identified.", ConfidenceMedium, TimingWindow},
	"tcp-retransmits":           {"TCP is resending a high share of its segments.", "Not identified. Packets are lost or delayed somewhere between this node and its peers.", ConfidenceLow, TimingWindow},
	"tcp-zero-window":           {"This node is telling senders to stop because receive buffers are full.", "Applications here read more slowly than data arrives.", ConfidenceMedium, TimingWindow},
	"reverse-path-drops":        {"The kernel is discarding packets because of reverse-path filtering.", "A packet arrived on an interface the node would not use to reply. Why the path is asymmetric is not identified.", ConfidenceHigh, TimingWindow},
	"conntrack-insert-failed":   {"Some new connections could not be added to connection tracking.", "Often two packets racing for one connection (parallel DNS lookups) or a source port clash under SNAT; this counter does not say which.", ConfidenceLow, TimingWindow},
	"receive-cpu-imbalance":     {"One CPU is doing most of the network receive work.", "Receive work is not spread across CPUs: one queue, one large flow or interrupt placement.", ConfidenceMedium, TimingWindow},
	"clock-unsynchronised":      {"The node's clock is not synchronised.", "The kernel reports no synchronisation. Why the time service is not working is not identified.", ConfidenceHigh, TimingCurrent},
	"service-without-endpoints": {"A Kubernetes service has no ready pod to send traffic to.", "No pod matching the service's selector has a ready container.", ConfidenceHigh, TimingCurrent},
	"dns-search-expansion":      {"Lookups of outside names are failing with cluster suffixes appended.", "The resolver's search list (ndots) is tried before the real name. A headless service name can look the same.", ConfidenceMedium, TimingSinceStart},
}

func fromNetDiag(r *Report, d netdiag.Report) {
	one := func(node string, f netdiag.Finding) {
		ru, ok := netdiagRules[f.ID]
		if !ok {
			// A check added without a rule here: repeat it, claim nothing more.
			ru = rule{what: "A network diagnostics check raised a finding.", cause: "Not identified.", confidence: ConfidenceLow, timing: TimingWindow}
		}
		e := Explanation{
			ID: f.ID, Source: "netdiag", Node: node, Subject: f.Subject, Severity: f.Severity,
			What: f.Title + ". " + ru.what, HowWeKnow: append([]string{}, f.Evidence...), Timing: ru.timing,
			Cause: ru.cause, Confidence: ru.confidence, Tradeoff: f.Tradeoff,
			Check: f.Commands.Check, Try: f.Commands.Fix, Verify: f.Commands.Verify, Undo: f.Commands.Undo,
			redacted: Redacted{ID: f.ID, What: ru.what, Cause: ru.cause, Measurements: measurementsFromText(f.Evidence)},
		}
		e.Note = f.Hint
		if ru.timing == TimingSinceStart {
			e.Note += " This is a running total since the agent's counters started: it may not be happening now."
		}
		if e.Try == "" {
			e.Note += " " + noFixNote
		}
		r.add(e)
	}
	for _, n := range d.Nodes {
		if r.WindowSeconds < n.WindowSeconds {
			r.WindowSeconds = n.WindowSeconds
		}
		for _, f := range n.Findings {
			one(n.Node, f)
		}
		if n.Warming {
			r.NotChecked = append(r.NotChecked, n.Node+": counter checks are warming up and need two reports")
		}
		if len(n.Unknown) > 0 {
			r.NotChecked = append(r.NotChecked, n.Node+": unreadable (unknown, not zero): "+strings.Join(n.Unknown, ", "))
		}
	}
	for _, f := range d.Cluster {
		one("", f)
	}
	for _, u := range d.ClusterUnknown {
		r.NotChecked = append(r.NotChecked, "cluster: "+u)
	}
}

func fromTuning(r *Report, t tuning.Report) {
	for _, n := range t.Nodes {
		if r.WindowSeconds < n.WindowSeconds {
			r.WindowSeconds = n.WindowSeconds
		}
		for _, s := range n.Suggestions {
			what := s.Title + "."
			e := Explanation{
				ID: s.ID, Source: "tuning", Node: n.Node, Severity: s.Severity, What: what,
				HowWeKnow: tuningEvidence(s.Evidence, n.WindowSeconds), Timing: tuningTiming(s.Evidence),
				Cause: s.Why, Confidence: ConfidenceMedium, Tradeoff: s.Tradeoff,
				Try: s.Commands.Apply, Persist: s.Commands.Persist, Verify: s.Commands.Verify, Undo: s.Commands.Undo,
				redacted: Redacted{ID: tuningKind(s.ID), What: "The tuning advisor suggests changing a limit.", Measurements: measurementsFromEvidence(s.Evidence)},
			}
			if s.Suggested != "" {
				e.Note = fmt.Sprintf("%s: %s now, %s suggested as a starting point. Change one thing, then watch the counter.", s.Tunable, s.Current, s.Suggested)
			}
			r.add(e)
		}
		for _, x := range n.NotTunable {
			// Netra's own policy is the one entry drop attribution cannot name.
			if len(x.Evidence) != 1 || x.Evidence[0].Name != "netra.policy_drops" {
				continue
			}
			const what, cause = "Netra's own policy is dropping packets.", "A Netra deny or rate rule matched. Whether that is intended depends on the rule."
			r.add(Explanation{
				ID: "netra-policy-drops", Source: "tuning", Node: n.Node, Severity: netdiag.SeverityWarning, What: what,
				HowWeKnow: tuningEvidence(x.Evidence, n.WindowSeconds), Timing: TimingWindow, Cause: cause, Confidence: ConfidenceHigh,
				Check: "netractl drops", Verify: "netractl netdiag explain   # this entry disappears once no rule drops in the window",
				Note:     "Review the rule on the Drops page and change it only if it is wrong.",
				redacted: Redacted{ID: "netra-policy-drops", What: what, Cause: cause, Measurements: measurementsFromEvidence(x.Evidence)},
			})
		}
		if n.Warming {
			r.NotChecked = append(r.NotChecked, n.Node+": counter checks are warming up and need two reports")
		}
		if len(n.Unknown) > 0 {
			r.NotChecked = append(r.NotChecked, n.Node+": unreadable by the tuning advisor (unknown, not zero): "+strings.Join(n.Unknown, ", "))
		}
	}
}

func tuningEvidence(ev []tuning.Evidence, seconds float64) []string {
	out := []string{}
	for _, e := range ev {
		if e.Delta > 0 {
			out = append(out, fmt.Sprintf("%s +%d in %.0f s (%.2f/s), %s", e.Name, e.Delta, seconds, e.PerSecond, e.Scope))
		} else {
			out = append(out, fmt.Sprintf("%s = %s, %s", e.Name, e.Value, e.Scope))
		}
	}
	return out
}

func tuningTiming(ev []tuning.Evidence) string {
	if slices.ContainsFunc(ev, func(e tuning.Evidence) bool { return e.Delta > 0 }) {
		return TimingWindow
	}
	return TimingCurrent
}

// tuningKind drops the process or interface name some suggestion IDs carry.
func tuningKind(id string) string {
	for _, p := range []string{"nofile", "nic-ring"} {
		if strings.HasPrefix(id, p+"-") {
			return p
		}
	}
	return id
}

var safeCounter = regexp.MustCompile(`^(TcpExt|Tcp|Udp|Udp6|Ip|IpExt|softnet|nf|conntrack|arp|ndisc|netra|dropreason)\.[A-Za-z0-9_]+$`)

// safeCounterName removes interface and queue names from a counter name, and
// returns "" for anything that is not a known counter family.
func safeCounterName(name string) string {
	parts := strings.Split(name, ".")
	switch parts[0] {
	case "nic", "link", "bond", "qdisc":
		name = parts[0] + "." + parts[len(parts)-1]
		if regexp.MustCompile(`^[a-z]+\.[a-z_]+$`).MatchString(name) {
			return name
		}
		return ""
	}
	if safeCounter.MatchString(name) {
		return name
	}
	return ""
}

var windowed = regexp.MustCompile(`^(\S+) \+(\d+) in `)

func measurementsFromText(evidence []string) []Measurement {
	var out []Measurement
	for _, e := range evidence {
		if m := windowed.FindStringSubmatch(e); m != nil {
			n, err := strconv.ParseUint(m[2], 10, 64)
			if name := safeCounterName(m[1]); err == nil && name != "" {
				out = append(out, Measurement{Counter: name, Increase: n})
			}
		}
	}
	return out
}

func measurementsFromEvidence(ev []tuning.Evidence) []Measurement {
	var out []Measurement
	for _, e := range ev {
		if name := safeCounterName(e.Name); name != "" && e.Delta > 0 {
			out = append(out, Measurement{Counter: name, Increase: e.Delta})
		}
	}
	return out
}
