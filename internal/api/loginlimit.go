// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	loginFailWindow = time.Minute
	loginFailMax    = 10
	loginTrackMax   = 4096
)

// loginLimiter counts failed session logins per client address. It exists so a
// weak operator-set API key cannot be guessed at wire speed through
// POST /api/v1/session. Only failures count and only the session endpoint is
// limited: a correct token always logs in once the window passes, and bearer
// requests on other routes are never refused by it. The table is bounded.
type loginLimiter struct {
	mu   sync.Mutex
	fail map[string]*loginFails
}

type loginFails struct {
	n     int
	start time.Time
}

func loginClient(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// blocked reports whether the client has used up its failures, and how long
// until the window resets.
func (l *loginLimiter) blocked(key string, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.fail[key]
	if f == nil {
		return 0, false
	}
	if now.Sub(f.start) >= loginFailWindow {
		delete(l.fail, key)
		return 0, false
	}
	if f.n >= loginFailMax {
		return loginFailWindow - now.Sub(f.start), true
	}
	return 0, false
}

func (l *loginLimiter) failed(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail == nil {
		l.fail = map[string]*loginFails{}
	}
	if f := l.fail[key]; f != nil && now.Sub(f.start) < loginFailWindow {
		f.n++
		return
	}
	if len(l.fail) >= loginTrackMax {
		for k, f := range l.fail {
			if now.Sub(f.start) >= loginFailWindow {
				delete(l.fail, k)
			}
		}
		if len(l.fail) >= loginTrackMax {
			return // table full of live windows: stop tracking new clients rather than grow
		}
	}
	l.fail[key] = &loginFails{n: 1, start: now}
}
