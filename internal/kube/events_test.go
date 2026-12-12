// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package kube

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseWarningEvents(t *testing.T) {
	raw := []byte(`{"items":[
		{"type":"Warning","reason":"Unhealthy","message":"Readiness probe failed: HTTP","count":2,
		 "involvedObject":{"kind":"Pod","name":"api","namespace":"app"},
		 "lastTimestamp":"2026-09-18T12:00:00Z"},
		{"type":"Normal","reason":"Pulled","message":"image","involvedObject":{"kind":"Pod","name":"skip","namespace":"app"}},
		{"type":"Warning","reason":"BackOff","message":"secret token leaked in text","involvedObject":{"kind":"Pod","name":"auth","namespace":"app"}},
		{"type":"Warning","reason":"OOMKilled","message":"node","involvedObject":{"kind":"Node","name":"n1"}}
	]}`)
	got := ParseWarningEvents(raw)
	if len(got) != 2 {
		t.Fatalf("len %d %+v", len(got), got)
	}
	if got[0].Pod != "api" || got[0].Reason != "Unhealthy" || got[0].MessageOmitted {
		t.Fatalf("%+v", got[0])
	}
	if !got[1].MessageOmitted || got[1].Message != "" || got[1].Reason != "BackOff" {
		t.Fatalf("%+v", got[1])
	}
	if strings.Contains(got[1].Message, "token") {
		t.Fatal("token leaked")
	}
}

func eventsServer(t *testing.T, items []string, seen *[]string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = append(*seen, r.URL.Query().Get("fieldSelector"))
		fmt.Fprintf(w, `{"metadata":{},"items":[%s]}`, strings.Join(items, ","))
	}))
	t.Cleanup(srv.Close)
	return NewForTesting(srv.URL, srv.Client())
}

func warn(pod, ts string) string {
	return fmt.Sprintf(`{"type":"Warning","reason":"BackOff","message":"m","involvedObject":{"kind":"Pod","name":%q,"namespace":"app"},"lastTimestamp":%q}`, pod, ts)
}

// The API lists events by key, not by time. With more than the response cap
// the newest events must be the ones kept.
func TestListWarningEventsKeepsTheNewestWhenOverTheCap(t *testing.T) {
	var items []string
	for i := 0; i < maxWarningEvents+50; i++ {
		items = append(items, warn(fmt.Sprintf("old-%03d", i), "2026-09-18T10:00:00Z"))
	}
	items = append(items, warn("zz-newest", "2026-09-18T12:00:00Z")) // sorts last by name
	var seen []string
	c := eventsServer(t, items, &seen)
	got, err := c.ListWarningEvents(context.Background(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != maxWarningEvents {
		t.Fatalf("len %d, want %d", len(got), maxWarningEvents)
	}
	if got[0].Pod != "zz-newest" {
		t.Fatalf("newest event dropped or not first: %s", got[0].Pod)
	}
}

// Asking for one pod must find its events however many other pods warn, and
// the pod name goes to the API server as a field selector.
func TestListWarningEventsForOnePod(t *testing.T) {
	var items []string
	for i := 0; i < maxWarningEvents+50; i++ {
		items = append(items, warn(fmt.Sprintf("a-%03d", i), "2026-09-18T12:00:00Z"))
	}
	items = append(items, warn("web-1", "2026-09-18T09:00:00Z"))
	var seen []string
	c := eventsServer(t, items, &seen)
	got, err := c.ListWarningEvents(context.Background(), "app", "web-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Pod != "web-1" {
		t.Fatalf("got %+v", got)
	}
	if len(seen) == 0 || !strings.Contains(seen[0], "involvedObject.name=web-1") {
		t.Fatalf("pod not sent as a field selector: %v", seen)
	}
}

func TestListWarningEventsRejectsAPodNameThatCouldEditTheSelector(t *testing.T) {
	var seen []string
	c := eventsServer(t, []string{warn("web-1", "2026-09-18T09:00:00Z")}, &seen)
	got, err := c.ListWarningEvents(context.Background(), "", "x,involvedObject.kind=Node")
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v err=%v", got, err)
	}
	if len(seen) != 0 {
		t.Fatalf("the API server was asked: %v", seen)
	}
}

func TestEventMessageTruncationKeepsValidUTF8(t *testing.T) {
	msg := "x" + strings.Repeat("é", 100) // byte 180 falls inside a two-byte rune
	got, omitted := scrubEventMessage(msg)
	if omitted || !utf8.ValidString(got) || len(got) > 180 || len(got) < 177 {
		t.Fatalf("omitted=%v valid=%v len=%d", omitted, utf8.ValidString(got), len(got))
	}
	short, _ := scrubEventMessage("  Back-off restarting failed container  ")
	if short != "Back-off restarting failed container" {
		t.Fatalf("%q", short)
	}
	for _, w := range []string{"Password", "my SECRET", "Bearer abc", "authorization: x", "a token"} {
		if m, o := scrubEventMessage(w); !o || m != "" {
			t.Errorf("%q not omitted", w)
		}
	}
}
