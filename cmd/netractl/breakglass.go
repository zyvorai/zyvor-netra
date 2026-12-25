// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
)

const breakGlassFlag = "--break-glass"

// takeBreakGlass removes --break-glass WHY from the arguments of an ebpf
// command that adds or changes a rule, and returns WHY. The commands read their
// other arguments by position, so it must be gone before they do. "mode
// enforce" reads the flag itself: it goes in the request body.
func takeBreakGlass() (string, error) {
	if len(os.Args) > 2 && os.Args[2] == "mode" {
		return "", nil
	}
	i := slices.Index(os.Args, breakGlassFlag)
	if i < 0 {
		return "", nil
	}
	if i+1 >= len(os.Args) || strings.TrimSpace(os.Args[i+1]) == "" {
		return "", fmt.Errorf("--break-glass requires a justification of 8 to 200 characters")
	}
	why := os.Args[i+1]
	rest := slices.Concat(os.Args[:i], os.Args[i+2:])
	if !takesBreakGlass(rest[2:]) {
		return "", fmt.Errorf("--break-glass applies to commands that add or change a rule: deny add|import, cidr|port|uid|dns|sni|process|capability add, rate set, rules patch|rollback, netpol rule add, netpol v2 enable, netpol quarantine, mode enforce")
	}
	os.Args = rest
	return why, nil
}

// takesBreakGlass reports whether the ebpf command in args sends a request the
// lease rails judge.
func takesBreakGlass(args []string) bool {
	at := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch at(0) {
	case "deny":
		return at(1) == "add" || at(1) == "import"
	case "cidr", "port", "uid", "dns", "sni", "process", "capability":
		return at(1) == "add"
	case "rate":
		return at(1) == "set"
	case "rules":
		return at(1) == "patch" || at(1) == "rollback"
	case "netpol":
		return at(1) == "quarantine" || (at(1) == "rule" && at(2) == "add") || (at(1) == "v2" && at(2) == "enable")
	}
	return false
}

func breakGlassHeaders(why string) map[string]string {
	if why == "" {
		return nil
	}
	return map[string]string{"X-Netra-Break-Glass": why}
}

// breakGlassHint says how to answer a refusal that a justification can waive.
func breakGlassHint(status int, body []byte) string {
	var r struct {
		Required bool `json:"breakGlassRequired"`
	}
	if status != http.StatusUnprocessableEntity || json.Unmarshal(body, &r) != nil || !r.Required {
		return ""
	}
	return ` (re-run with --break-glass "reason")`
}
