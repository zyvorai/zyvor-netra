// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package faultexplain

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode"
)

const (
	maxRedacted  = 20
	maxNarrative = 2000
)

// Redacted is all a model is ever given about one explanation. Every string in
// it is written by Netra or is a counter or drop-reason name from a fixed
// pattern: no node, interface, address, host, DNS, pod, process or command.
type Redacted struct {
	ID           string        `json:"id"`
	Severity     string        `json:"severity"`
	Confidence   string        `json:"confidence"`
	Timing       string        `json:"timing"`
	What         string        `json:"what"`
	Cause        string        `json:"likelyCause,omitempty"`
	Measurements []Measurement `json:"measurements,omitempty"`
}

// Measurement is how much one counter rose.
type Measurement struct {
	Counter  string `json:"counter"`
	Increase uint64 `json:"increase"`
}

// Redacted returns what may be sent to a model for this report.
func (r Report) Redacted() []Redacted {
	out := []Redacted{}
	for _, e := range r.Explanations {
		if len(out) == maxRedacted {
			break
		}
		out = append(out, e.redacted)
	}
	return out
}

// TextRewriter is the existing optional provider (internal/ai.Provider).
type TextRewriter interface {
	RewriteText(ctx context.Context, systemPrompt, userPrompt string) (string, error)
}

const systemPrompt = "You summarise network faults for an operator. Use only the JSON you are given. " +
	"Say which fault to look at first and why, in plain words, under 150 words. " +
	"Never state a cause more firmly than its confidence allows, never invent numbers, names or causes, " +
	"and never write commands or settings: the operator already has them. " +
	"A since-start timing means the fault may be over."

// Narrate asks the model for a short overview. The result is text only: nothing
// is parsed from it or run.
func Narrate(ctx context.Context, p TextRewriter, r Report) (string, error) {
	findings := r.Redacted()
	if len(findings) == 0 {
		return "", errors.New("nothing to summarise")
	}
	body, err := json.Marshal(findings)
	if err != nil {
		return "", err
	}
	text, err := p.RewriteText(ctx, systemPrompt, "Findings:\n"+string(body))
	if err != nil {
		return "", err
	}
	text = strings.TrimSpace(strings.Map(func(c rune) rune {
		if c != '\n' && (unicode.IsControl(c) || unicode.Is(unicode.Cf, c)) {
			return -1
		}
		return c
	}, text))
	if runes := []rune(text); len(runes) > maxNarrative {
		text = string(runes[:maxNarrative]) + "..."
	}
	return text, nil
}
