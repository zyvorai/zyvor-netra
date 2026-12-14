// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package notify

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeSMTP accepts one session, returns the DATA section it received.
func fakeSMTP(t *testing.T) (addr string, got chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got = make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		w := func(s string) { c.Write([]byte(s + "\r\n")) }
		w("220 fake")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					got <- data.String()
					w("250 ok")
					continue
				}
				data.WriteString(line)
				continue
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				w("250 fake")
			case strings.HasPrefix(cmd, "DATA"):
				inData = true
				w("354 go")
			case strings.HasPrefix(cmd, "QUIT"):
				w("221 bye")
				return
			default:
				w("250 ok")
			}
		}
	}()
	return ln.Addr().String(), got
}

func TestEmailSubjectCannotInjectHeaders(t *testing.T) {
	addr, got := fakeSMTP(t)
	cfg := EmailConfig{SMTPHost: addr, From: "netra@example.com", To: []string{"ops@example.com"}}
	cfg.name = "mail"
	ev := Event{Source: "health", Kind: "k", Severity: "critical", Subject: "pod-x\r\nBcc: evil@example.net"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := smtpSend(ctx, cfg, Title(ev), Plain(ev)); err != nil {
		t.Fatal(err)
	}
	data := <-got
	head, _, _ := strings.Cut(data, "\r\n\r\n")
	for _, l := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(strings.ToLower(l), "bcc:") {
			t.Fatalf("event text injected a header: %q", head)
		}
	}
}

func TestEmailSendHonoursContextOnStalledServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(10 * time.Second) // accept, never speak
		}
	}()
	cfg := EmailConfig{SMTPHost: ln.Addr().String(), From: "a@example.com", To: []string{"b@example.com"}}
	cfg.name = "mail"
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- smtpSend(ctx, cfg, "s", "b") }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected an error from a server that never answers")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("smtpSend ignored its context deadline and hung on a stalled server")
	}
}
