// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/zyvorai/netra/internal/tuning"
)

// tuningCmd is `netractl tuning [WINDOW] [--node NAME] [--json]`. It only reads:
// the commands it prints are for the operator to run.
func tuningCmd(args []string) error {
	q := url.Values{}
	asJSON := false
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--json":
			asJSON = true
		case a == "--node" && i+1 < len(args):
			i++
			q.Set("node", args[i])
		default:
			if _, err := time.ParseDuration(a); err != nil {
				return fmt.Errorf("usage: netractl tuning [WINDOW] [--node NAME] [--json]")
			}
			q.Set("window", a)
		}
	}
	path := "/api/v1/tuning"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	out, status, err := doRequest("GET", path, nil, nil)
	if err != nil {
		return err
	}
	if status >= 300 {
		return fmt.Errorf("%s: %s", http.StatusText(status), strings.TrimSpace(string(out)))
	}
	if asJSON {
		fmt.Println(strings.TrimSpace(string(out)))
		return nil
	}
	var rep tuning.Report
	if err := json.Unmarshal(out, &rep); err != nil {
		return fmt.Errorf("decode tuning report: %w", err)
	}
	printTuning(os.Stdout, rep)
	return nil
}

func printTuning(w io.Writer, rep tuning.Report) {
	if len(rep.Nodes) == 0 {
		fmt.Fprintln(w, "No node is reporting tuning data (no fresh agent, or an older agent).")
		return
	}
	evidence := func(ev []tuning.Evidence) string {
		var parts []string
		for _, e := range ev {
			if e.Value != "" {
				parts = append(parts, fmt.Sprintf("%s=%s [%s]", e.Name, e.Value, e.Scope))
			} else {
				parts = append(parts, fmt.Sprintf("%s +%d (%.2f/s) [%s]", e.Name, e.Delta, e.PerSecond, e.Scope))
			}
		}
		return strings.Join(parts, "; ")
	}
	block := func(label, text string) {
		if text == "" {
			return
		}
		fmt.Fprintf(w, "    %s:\n      %s\n", label, strings.ReplaceAll(text, "\n", "\n      "))
	}
	for _, n := range rep.Nodes {
		window := fmt.Sprintf("window %.0fs", n.WindowSeconds)
		if n.Warming {
			window = "warming up: counter rates need two samples"
		}
		fmt.Fprintf(w, "%s  (%s; netns %s; process scan %s)\n", n.Node, window, n.NetNS, n.ProcessScope)
		var path []string
		for _, s := range n.Stages {
			state := s.Status
			if s.Status == "drops" {
				state = fmt.Sprintf("%d drops", s.Drops)
			}
			if s.ID == "app" && s.Status == "unknown" {
				state = "see used"
			}
			path = append(path, s.ID+": "+state)
		}
		fmt.Fprintf(w, "  path  %s\n", strings.Join(path, " | "))
		for _, g := range n.Gauges {
			if g.Known {
				fmt.Fprintf(w, "  used  %-48s %d / %d (%.0f%%)\n", g.Label, g.Used, g.Limit, g.Percent)
			} else {
				fmt.Fprintf(w, "  used  %-48s unknown\n", g.Label)
			}
		}
		if len(n.Suggestions) == 0 {
			fmt.Fprintln(w, "  No change is supported by the evidence.")
		}
		for _, s := range n.Suggestions {
			fmt.Fprintf(w, "\n  %d. [%s] %s (stage %s)\n", s.Rank, s.Severity, s.Title, s.Stage)
			if s.Suggested != "" {
				fmt.Fprintf(w, "    %s: %s -> %s (%s)\n", s.Tunable, s.Current, s.Suggested, s.Direction)
			} else {
				fmt.Fprintf(w, "    %s: current %s, no value proposed\n", s.Tunable, s.Current)
			}
			fmt.Fprintf(w, "    evidence: %s\n    why: %s\n    trade-off: %s\n    scope: %s\n", evidence(s.Evidence), s.Why, s.Tradeoff, s.Scope)
			block("apply", s.Commands.Apply)
			block("persist", s.Commands.Persist)
			block("verify", s.Commands.Verify)
			block("undo", s.Commands.Undo)
		}
		for _, x := range n.NotTunable {
			fmt.Fprintf(w, "\n  not tunable: %s (stage %s)\n    evidence: %s\n    %s\n", x.Title, x.Stage, evidence(x.Evidence), x.Why)
		}
		if len(n.Unknown) > 0 {
			fmt.Fprintf(w, "\n  unreadable (unknown, not zero): %s\n", strings.Join(n.Unknown, ", "))
		}
		fmt.Fprintln(w)
	}
}
