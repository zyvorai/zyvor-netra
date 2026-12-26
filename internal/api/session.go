// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	sessionCookie = "netra_session"
	sessionTTL    = 12 * time.Hour

	// DefaultRememberDays is how long "Keep me signed in on this device"
	// lasts when NETRA_SESSION_REMEMBER_DAYS is not set.
	DefaultRememberDays = 30
	maxRememberDays     = 365
)

// ParseRememberDays reads NETRA_SESSION_REMEMBER_DAYS: unset means the
// default, 0 switches "Keep me signed in" off. Anything that is not a whole
// number of days up to a year is an error, and the returned lifetime is zero.
func ParseRememberDays(v string) (time.Duration, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return DefaultRememberDays * 24 * time.Hour, nil
	}
	days, err := strconv.Atoi(v)
	if err != nil || days < 0 || days > maxRememberDays {
		return 0, fmt.Errorf("NETRA_SESSION_REMEMBER_DAYS must be a number of days from 0 (off) to %d, got %q", maxRememberDays, v)
	}
	return time.Duration(days) * 24 * time.Hour, nil
}

// rememberLifetime is how long a remembered sign-in would last for this
// request, or zero when none is offered: switched off, no API key, a plain
// HTTP connection (the cookie could not be marked Secure), or no state file
// (a sign-out would be forgotten at the next restart, and the cookie, still
// correctly signed, would work again).
func (s *Server) rememberLifetime(r *http.Request) time.Duration {
	if s.apiKey == "" || !secureRequest(r) || !s.store.Persistent() {
		return 0
	}
	return s.rememberTTL
}

// sessionInfo tells the sign-in form, before anyone has signed in, whether to
// offer "Keep me signed in on this device" and for how long.
func (s *Server) sessionInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"rememberDays": int(s.rememberLifetime(r) / (24 * time.Hour))})
}

// sessionCreate exchanges a valid API token for an HttpOnly session cookie.
// The cookie is an expiry plus an HMAC, not the token itself, so the dashboard
// does not have to keep the bearer in browser storage.
func (s *Server) sessionCreate(w http.ResponseWriter, r *http.Request) {
	if s.apiKey == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "authRequired": false})
		return
	}
	client := loginClient(r)
	if wait, blocked := s.logins.blocked(client, time.Now()); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		errorJSON(w, http.StatusTooManyRequests, "too many failed sign-in attempts; try again shortly")
		return
	}
	var body struct {
		Token    string `json:"token"`
		Remember bool   `json:"remember"`
	}
	if err := decodeJSON(r, &body, 1<<16); err != nil {
		errorJSON(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if !secureEq(strings.TrimSpace(body.Token), s.apiKey) {
		s.metricsData.authFailures.Add(1)
		s.logins.failed(client, time.Now())
		errorJSON(w, http.StatusUnauthorized, "invalid API token")
		return
	}
	now := time.Now()
	ttl, raw, remembered := sessionTTL, "", false
	if keep := s.rememberLifetime(r); body.Remember && keep > 0 {
		ttl, raw, remembered = keep, s.mintRememberedSession(now, keep), true
	} else {
		raw = s.mintSession(now.Add(sessionTTL))
	}
	setSessionCookie(w, r, raw, int(ttl.Seconds()))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "remembered": remembered})
}

// sessionDelete ends the session on the controller too: clearing the browser's
// cookie alone left any copy of it valid until it expired.
func (s *Server) sessionDelete(w http.ResponseWriter, r *http.Request) {
	setSessionCookie(w, r, "", -1)
	if s.sessionValid(r) {
		c, _ := r.Cookie(sessionCookie)
		expStr, _, _ := strings.Cut(c.Value, ".")
		exp, _ := strconv.ParseInt(expStr, 10, 64)
		if err := s.store.RevokeSession(sessionID(c.Value), time.Unix(exp+1, 0)); err != nil {
			s.metricsData.statePersistErrors.Add(1)
			errorJSON(w, http.StatusInsufficientStorage, "signed out in this browser, but the revocation was not saved: "+err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// A session cookie is "expiry.nonce.hmac". The nonce keeps two sign-ins in the
// same second apart, so signing one out does not end the other. A remembered
// one is "expiry.nonce.r<issued>.hmac": the signed issue time lets a lowered or
// switched-off NETRA_SESSION_REMEMBER_DAYS end cookies handed out before.
func (s *Server) mintSession(exp time.Time) string {
	return s.sign(sessionPayload(exp))
}

func (s *Server) mintRememberedSession(issued time.Time, ttl time.Duration) string {
	return s.sign(sessionPayload(issued.Add(ttl)) + ".r" + strconv.FormatInt(issued.Unix(), 10))
}

func sessionPayload(exp time.Time) string {
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce) // never fails since Go 1.24
	return strconv.FormatInt(exp.Unix(), 10) + "." + hex.EncodeToString(nonce)
}

func (s *Server) sign(payload string) string {
	return payload + "." + s.sessionMAC(payload)
}

func (s *Server) sessionMAC(payload string) string {
	mac := hmac.New(sha256.New, []byte(s.apiKey))
	_, _ = mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func sessionID(cookie string) string {
	sum := sha256.Sum256([]byte(cookie))
	return hex.EncodeToString(sum[:])
}

func (s *Server) sessionValid(r *http.Request) bool {
	if s.apiKey == "" {
		return false
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	i := strings.LastIndexByte(c.Value, '.')
	if i < 0 || len(c.Value)-i-1 != sha256.Size*2 {
		return false
	}
	payload, sig := c.Value[:i], c.Value[i+1:]
	parts := strings.Split(payload, ".")
	if len(parts) < 2 || len(parts) > 3 || parts[1] == "" {
		return false
	}
	now := time.Now().Unix()
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || now > exp {
		return false
	}
	if len(parts) == 3 {
		v, remembered := strings.CutPrefix(parts[2], "r")
		issued, err := strconv.ParseInt(v, 10, 64)
		if !remembered || err != nil || s.rememberTTL <= 0 || now > issued+int64(s.rememberTTL/time.Second) {
			return false
		}
	}
	return subtleConstantEq(sig, s.sessionMAC(payload)) && !s.store.SessionRevoked(sessionID(c.Value))
}

func subtleConstantEq(got, want string) bool {
	return len(got) == len(want) && hmac.Equal([]byte(got), []byte(want))
}

// secureRequest reports whether the browser reached the console over HTTPS,
// here or at a proxy in front.
func secureRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   secureRequest(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   maxAge,
	})
}

// cookieCSRF reports a state-changing request that the session cookie alone
// authenticates and that did not come from the console's own origin. The cookie
// is SameSite=Strict, which does not exclude a page on a sibling host or port
// of the same site, and the handlers accept a JSON body sent as text/plain,
// which needs no preflight. A bearer token is not ambient, so it is never
// refused here. Browsers send Origin on every non-GET request and
// Sec-Fetch-Site on every request; a caller that sends neither (netractl,
// scripts) is not a browser carrying someone's cookie.
func (s *Server) cookieCSRF(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	if bearer(r) != "" || !s.sessionValid(r) {
		return false
	}
	if r.Header.Get("Origin") != "" {
		return !sameOriginOrListed(r)
	}
	switch strings.ToLower(r.Header.Get("Sec-Fetch-Site")) {
	case "same-site", "cross-site":
		return true
	}
	return false
}
