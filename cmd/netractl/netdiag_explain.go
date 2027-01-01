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
	"unicode"

	"github.com/zyvorai/netra/internal/faultexplain"
)

// netdiagExplainCmd is `netractl netdiag explain [WINDOW] [--node NAME]
// [--rewrite] [--json]`. It only reads.
func netdiagExplainCmd(args []string) error {
	q := url.Values{}
	asJSON := false
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--json":
			asJSON = true
		case a == "--rewrite":
			q.Set("rewrite", "true")
		case a == "--node" && i+1 < len(args):
			i++
			q.Set("node", args[i])
		default:
			if _, err := time.ParseDuration(a); err != nil {
				return fmt.Errorf("usage: netractl netdiag explain [WINDOW] [--node NAME] [--rewrite] [--json]")
			}
			q.Set("window", a)
		}
	}
	path := "/api/v1/netdiag/explain"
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
	var rep faultexplain.Report
	if err := json.Unmarshal(out, &rep); err != nil {
		return fmt.Errorf("decode network fault explanations: %w", err)
	}
	printExplanations(os.Stdout, rep)
	return nil
}

// terminalSafe drops control and format characters: names in a report come from
// the network and must not drive the terminal.
func terminalSafe(s string) string {
	return strings.Map(func(c rune) rune {
		if c != '\n' && (unicode.IsControl(c) || unicode.Is(unicode.Cf, c)) {
			return '?'
		}
		return c
	}, s)
}

func printExplanations(w io.Writer, rep faultexplain.Report) {
	block := func(label, text string) {
		if text != "" {
			fmt.Fprintf(w, "  %-11s %s\n", label, strings.ReplaceAll(terminalSafe(text), "\n", "\n              "))
		}
	}
	if len(rep.Explanations) == 0 {
		fmt.Fprintln(w, "No fault to explain in what could be read.")
	}
	if rep.Narrative != "" {
		fmt.Fprintf(w, "AI overview (%s, unverified; the explanations below are the evidence):\n", terminalSafe(rep.NarrativeModel))
		block("", rep.Narrative)
		fmt.Fprintln(w)
	}
	block("AI:", rep.NarrativeError)
	for i, e := range rep.Explanations {
		where := e.Node
		if where == "" {
			where = "cluster"
		}
		fmt.Fprintf(w, "%d. [%s] %s: %s\n", i+1, e.Severity, terminalSafe(where), terminalSafe(e.What))
		block("we know", strings.Join(e.HowWeKnow, "\n"))
		block("when", map[string]string{
			faultexplain.TimingWindow:     "rose during the window",
			faultexplain.TimingCurrent:    "current value",
			faultexplain.TimingSinceStart: "running total, may be old",
		}[e.Timing])
		block("cause", e.Cause+" (confidence: "+e.Confidence+")")
		block("note", e.Note)
		block("check", e.Check)
		block("try", e.Try)
		block("keep", e.Persist)
		block("cost", e.Tradeoff)
		block("verify", e.Verify)
		block("undo", e.Undo)
	}
	if len(rep.NotChecked) > 0 {
		fmt.Fprintln(w, "not checked (not the same as healthy):")
		for _, n := range rep.NotChecked {
			block("-", n)
		}
	}
}
