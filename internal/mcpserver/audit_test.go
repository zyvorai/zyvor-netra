// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mcpserver

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestPromptArgumentValuesAreNotExpandedAgain(t *testing.T) {
	srv := New("t", "1")
	if err := srv.RegisterPrompt(Prompt{Name: "p", Messages: []PromptMessage{{Role: "user", Text: "A={{a}} B={{b}}"}}}); err != nil {
		t.Fatal(err)
	}
	in := `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"p","arguments":{"a":"{{b}}","b":"X"}}}` + "\n"
	for i := 0; i < 40; i++ {
		var out bytes.Buffer
		if err := srv.Serve(context.Background(), strings.NewReader(in), &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), `A={{b}} B=X`) {
			t.Fatalf("run %d: an argument value was substituted into again: %s", i, out.String())
		}
	}
}
