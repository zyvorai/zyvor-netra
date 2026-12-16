// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package safehttp holds small HTTP client policies shared by Netra's outbound
// callers.
package safehttp

import (
	"errors"
	"net/http"
)

// SameOriginRedirect is a CheckRedirect that follows a redirect only while it
// stays on the original scheme and host:port, and otherwise hands back the
// redirect response itself (which callers see as a non-2xx status).
//
// Go's client strips the Authorization header only when the host name changes,
// and forwards every other header (an API-key header, for example) to any
// target. A redirect to another port, from https to http, or to another host
// would therefore carry a bearer key or API key somewhere the operator never
// configured.
func SameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if req.URL.Scheme != via[0].URL.Scheme || req.URL.Host != via[0].URL.Host {
		return http.ErrUseLastResponse
	}
	return nil
}
