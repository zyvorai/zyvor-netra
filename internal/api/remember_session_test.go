// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/store"
)

const day = 24 * time.Hour

var overTLS = map[string]string{"X-Forwarded-Proto": "https"}

func rememberEnv(t *testing.T, stateFile, key, days string) *authEnv {
	t.Helper()
	t.Setenv("NETRA_API_KEY", key)
	t.Setenv("NETRA_AGENT_KEY", "agent-key")
	t.Setenv("NETRA_SESSION_REMEMBER_DAYS", days)
	st, err := store.Open(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, st)
	return &authEnv{t: t, srv: srv, h: srv.Handler()}
}

func signIn(t *testing.T, e *authEnv, remember bool, hdr map[string]string) (*http.Cookie, bool) {
	t.Helper()
	body := `{"token":"` + e.srv.apiKey + `","remember":` + strconv.FormatBool(remember) + `}`
	rec := e.do("POST", "/api/v1/session", "", body, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign in: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Remembered bool `json:"remembered"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	c := rec.Result().Cookies()
	if len(c) != 1 {
		t.Fatalf("cookies: %v", c)
	}
	return c[0], out.Remembered
}

func whoamiWith(e *authEnv, value string) int {
	return e.do("GET", "/api/v1/whoami", "", "", map[string]string{"Cookie": sessionCookie + "=" + value}).Code
}

func offeredDays(t *testing.T, e *authEnv, hdr map[string]string) int {
	t.Helper()
	rec := e.do("GET", "/api/v1/session", "", "", hdr)
	var out struct {
		RememberDays int `json:"rememberDays"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		t.Fatalf("session info: %d %s", rec.Code, rec.Body.String())
	}
	return out.RememberDays
}

func TestRememberedSignInLifetimeAndCookie(t *testing.T) {
	e := rememberEnv(t, filepath.Join(t.TempDir(), "state.json"), testAPIKey, "")
	if got := offeredDays(t, e, overTLS); got != 30 {
		t.Fatalf("offered %d days, want 30", got)
	}
	for _, c := range []struct {
		remember bool
		want     time.Duration
	}{{false, sessionTTL}, {true, 30 * day}} {
		ck, remembered := signIn(t, e, c.remember, overTLS)
		if remembered != c.remember || ck.MaxAge != int(c.want/time.Second) {
			t.Errorf("remember=%v: remembered=%v MaxAge=%d", c.remember, remembered, ck.MaxAge)
		}
		if !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteStrictMode || strings.Contains(ck.Value, testAPIKey) {
			t.Errorf("remember=%v: cookie %+v", c.remember, ck)
		}
		exp, _ := strconv.ParseInt(strings.Split(ck.Value, ".")[0], 10, 64)
		if d := time.Until(time.Unix(exp, 0)); d > c.want || d < c.want-time.Minute {
			t.Errorf("remember=%v: signed expiry in %s, want %s", c.remember, d, c.want)
		}
		if code := whoamiWith(e, ck.Value); code != http.StatusOK {
			t.Errorf("remember=%v: whoami %d", c.remember, code)
		}
	}
}

func TestRememberIsNotOfferedWhereItCannotBeHonoured(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	for name, c := range map[string]struct {
		state, days string
		hdr         map[string]string
	}{
		"switched off":  {state, "0", overTLS},
		"bad value":     {state + "2", "thirty", overTLS},
		"plain HTTP":    {state + "3", "", nil},
		"no state file": {"", "", overTLS},
	} {
		e := rememberEnv(t, c.state, testAPIKey, c.days)
		if got := offeredDays(t, e, c.hdr); got != 0 {
			t.Errorf("%s: offered %d days", name, got)
		}
		ck, remembered := signIn(t, e, true, c.hdr)
		if remembered || ck.MaxAge != int(sessionTTL/time.Second) {
			t.Errorf("%s: remembered=%v MaxAge=%d", name, remembered, ck.MaxAge)
		}
	}
}

func TestParseRememberDays(t *testing.T) {
	for in, want := range map[string]time.Duration{"": 30 * day, "0": 0, " 7 ": 7 * day, "365": 365 * day} {
		if got, err := ParseRememberDays(in); err != nil || got != want {
			t.Errorf("%q: %s, %v", in, got, err)
		}
	}
	for _, in := range []string{"-1", "366", "1.5", "30d", "forever"} {
		if got, err := ParseRememberDays(in); err == nil || got != 0 {
			t.Errorf("%q: %s, %v; want an error and zero", in, got, err)
		}
	}
}

func TestRememberedCookieExpiryAndForgery(t *testing.T) {
	e := rememberEnv(t, filepath.Join(t.TempDir(), "state.json"), testAPIKey, "30")
	s := e.srv
	good := s.mintRememberedSession(time.Now(), 30*day)
	if whoamiWith(e, good) != http.StatusOK {
		t.Fatal("a fresh remembered cookie was refused")
	}
	p := strings.Split(good, ".") // expiry, nonce, r<issued>, mac
	exp, _ := strconv.ParseInt(p[0], 10, 64)
	now := strconv.FormatInt(time.Now().Unix(), 10)
	bad := map[string]string{
		"expired":                s.mintRememberedSession(time.Now().Add(-31*day), 30*day),
		"extended expiry":        strings.Join([]string{strconv.FormatInt(exp+86400, 10), p[1], p[2], p[3]}, "."),
		"later issue time":       strings.Join([]string{p[0], p[1], "r" + now + "0", p[3]}, "."),
		"issue time stripped":    strings.Join([]string{p[0], p[1], p[3]}, "."),
		"signature changed":      good[:len(good)-1] + map[bool]string{true: "1", false: "0"}[strings.HasSuffix(good, "0")],
		"signed, not an issue":   s.sign(p[0] + "." + p[1] + ".x" + now),
		"signed, too many parts": s.sign(p[0] + "." + p[1] + "." + p[2] + ".extra"),
	}
	for name, v := range bad {
		if code := whoamiWith(e, v); code != http.StatusUnauthorized {
			t.Errorf("%s: got %d, want 401", name, code)
		}
	}
}

func TestRememberedSignInEndsOnSignOutAndStaysEndedAfterRestart(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	e := rememberEnv(t, state, testAPIKey, "")
	out, _ := signIn(t, e, true, overTLS)
	kept, _ := signIn(t, e, true, overTLS)
	if rec := e.do("DELETE", "/api/v1/session", "", "", map[string]string{"Cookie": sessionCookie + "=" + out.Value}); rec.Code != http.StatusOK {
		t.Fatalf("sign out: %d %s", rec.Code, rec.Body.String())
	}
	if whoamiWith(e, out.Value) != http.StatusUnauthorized || whoamiWith(e, kept.Value) != http.StatusOK {
		t.Fatal("sign out must end that sign-in and no other")
	}
	restart := func(key, days string) *authEnv {
		_ = e.srv.store.Close()
		e = rememberEnv(t, state, key, days)
		return e
	}
	restart(testAPIKey, "")
	if whoamiWith(e, out.Value) != http.StatusUnauthorized {
		t.Error("a signed-out cookie works again after a restart")
	}
	if whoamiWith(e, kept.Value) != http.StatusOK {
		t.Error("a remembered sign-in did not survive a restart")
	}
	if restart(testAPIKey, "0"); whoamiWith(e, kept.Value) != http.StatusUnauthorized {
		t.Error("switching the option off left a remembered sign-in open")
	}
	if restart("another-admin-key", ""); whoamiWith(e, kept.Value) != http.StatusUnauthorized {
		t.Error("rotating the API key left a remembered sign-in open")
	}
}

func TestLoweringTheLimitEndsOlderRememberedSignIns(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	e := rememberEnv(t, state, testAPIKey, "7")
	older := e.srv.mintRememberedSession(time.Now().Add(-8*day), 30*day)
	newer := e.srv.mintRememberedSession(time.Now().Add(-6*day), 30*day)
	if whoamiWith(e, older) != http.StatusUnauthorized || whoamiWith(e, newer) != http.StatusOK {
		t.Fatal("the lowered limit must count from the sign-in")
	}
}

func TestRememberedCookieIsSubjectToCSRF(t *testing.T) {
	e := rememberEnv(t, filepath.Join(t.TempDir(), "state.json"), testAPIKey, "")
	ck, _ := signIn(t, e, true, overTLS)
	for origin, refused := range map[string]bool{"https://evil.example.org": true, "https://example.com": false} {
		code := e.do("POST", "/api/v1/ebpf/capability", "", `{"name":"CAP_NET_RAW"}`,
			map[string]string{"Cookie": sessionCookie + "=" + ck.Value, "Origin": origin, "Content-Type": "text/plain"}).Code
		if (code == http.StatusForbidden) != refused || code == http.StatusUnauthorized {
			t.Errorf("%s: got %d", origin, code)
		}
	}
}
