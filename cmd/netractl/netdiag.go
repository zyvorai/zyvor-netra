// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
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

	"github.com/zyvorai/netra/internal/netdiag"
)

// netdiagCmd is `netractl netdiag [WINDOW] [--node NAME] [--json]`. It only
// reads: the commands it prints are for the operator to run.
func netdiagCmd(args []string) error {
	if len(args) > 0 && args[0] == "explain" {
		return netdiagExplainCmd(args[1:])
	}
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
				return fmt.Errorf("usage: netractl netdiag [WINDOW] [--node NAME] [--json]")
			}
			q.Set("window", a)
		}
	}
	path := "/api/v1/netdiag"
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
	var rep netdiag.Report
	if err := json.Unmarshal(out, &rep); err != nil {
		return fmt.Errorf("decode network diagnostics report: %w", err)
	}
	printNetDiag(os.Stdout, rep)
	return nil
}

func printNetDiag(w io.Writer, rep netdiag.Report) {
	if len(rep.Nodes) == 0 {
		fmt.Fprintln(w, "No node is reporting network diagnostics (no fresh agent, or an older agent).")
	}
	block := func(label, text string) {
		if text != "" {
			fmt.Fprintf(w, "    %-7s %s\n", label, strings.ReplaceAll(text, "\n", "\n            "))
		}
	}
	finding := func(f netdiag.Finding) {
		fmt.Fprintf(w, "  [%s] %s\n", f.Severity, f.Title)
		block("saw", strings.Join(f.Evidence, "; "))
		block("do", f.Hint)
		block("cost", f.Tradeoff)
		block("check", f.Commands.Check)
		block("fix", f.Commands.Fix)
		block("verify", f.Commands.Verify)
		block("undo", f.Commands.Undo)
	}
	for _, n := range rep.Nodes {
		state := fmt.Sprintf("last %.0f s", n.WindowSeconds)
		if n.Warming {
			state = "warming up: counter findings need two reports"
		}
		fmt.Fprintf(w, "%s (%s)\n", n.Node, state)
		if len(n.Findings) == 0 {
			fmt.Fprintln(w, "  No finding in what could be read.")
		}
		for _, f := range n.Findings {
			finding(f)
		}
		if len(n.Unknown) > 0 {
			fmt.Fprintf(w, "  unknown (not zero): %s\n", strings.Join(n.Unknown, ", "))
		}
	}
	if len(rep.Cluster) > 0 || len(rep.ClusterUnknown) > 0 {
		fmt.Fprintln(w, "cluster")
		for _, f := range rep.Cluster {
			finding(f)
		}
		if len(rep.ClusterUnknown) > 0 {
			fmt.Fprintf(w, "  unknown: %s\n", strings.Join(rep.ClusterUnknown, ", "))
		}
	}
}
