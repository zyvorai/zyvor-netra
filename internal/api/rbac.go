// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/zyvorai/netra/internal/oidcauth"
)

// Role model. Callers authenticate either with one of the static keys
// (NETRA_API_KEY, NETRA_CHATOPS_API_KEY) — always admin, exactly as before —
// or, when OIDC is configured, with an IdP-issued JWT whose claims map to
// viewer < operator < admin.
//
// The required role is decided from the matched route pattern (r.Pattern), so
// it is one central table rather than a check scattered over ~200 handlers,
// and a request cannot dodge it by path tricks the mux would normalise away.
//
//   - Reads (GET/HEAD/OPTIONS) need viewer …
//   - … except packet-bearing reads, which need operator (operatorGET).
//   - Computations that only look, though they POST, need viewer (viewerPOST).
//   - Everything else that changes state needs operator …
//   - … except the admin-only set: consoles, enforcement posture, policy
//     apply, feature toggles and other fleet-wide changes (adminOnly).
//   - Scoped credentials (namespace, cluster or tenant) cannot use admin-only
//     routes, read packet captures or change state, and may read only routes
//     whose handler filters to their scope or that carry no workload data
//     (requiresUnrestricted, scopeFilteredGET, scopeNeutralGET).
//
// Anything not listed falls to the safe default for its method, so a newly
// added mutating route is operator-gated without anyone remembering to.

// adminOnly lists route patterns that need the admin role.
var adminOnly = map[string]bool{
	// Shells, log streams and consoles into workloads.
	"GET /api/v1/pods/{namespace}/{name}/exec": true,
	"GET /api/v1/pods/{namespace}/{name}/logs": true,
	"GET /api/v1/vms/{namespace}/{name}/vnc":   true,
	// Fleet-wide enforcement posture.
	"PUT /api/v1/ebpf/mode":                true,
	"PUT /api/v1/ebpf/scope":               true,
	"PUT /api/v1/ebpf/shield":              true,
	"PUT /api/v1/ebpf/netpol/config":       true,
	"PUT /api/v1/ebpf/netpol/default-deny": true,
	"PUT /api/v1/ebpf/netpol/v2/config":    true,
	// Node-scoped allow-only isolation; can drop all of a node's egress.
	"PUT /api/v1/ebpf/node-isolation/{node}": true,
	// Cluster policy and lockdown.
	"POST /api/v1/policies/apply":                                  true,
	"POST /api/v1/policies/lockdown":                               true,
	"POST /api/v1/policies/gitops/resync":                          true,
	"POST /api/v1/policies/history/import":                         true,
	"POST /api/v1/policies/{namespace}/{name}/rollback/{revision}": true,
	"DELETE /api/v1/policies/{namespace}/{name}":                   true,
	"DELETE /api/v1/policies/lockdown/{namespace}/{name}":          true,
	// Rewrites deployment env on the cluster.
	"POST /api/v1/features/{id}": true,
	// Threat-intel feed replaces block lists.
	"PUT /api/v1/intel/feed":    true,
	"DELETE /api/v1/intel/feed": true,
	"POST /api/v1/intel/apply":  true,
}

// operatorGET lists reads that expose packet contents or capture control and
// therefore need more than viewer.
var operatorGET = map[string]bool{
	"GET /api/v1/vms/{node}/capture/ws":          true,
	"GET /api/v1/capture/artifacts/{id}":         true,
	"GET /api/v1/capture/artifacts/{id}/context": true,
}

// viewerPOST lists POSTs that compute an answer without changing state.
var viewerPOST = map[string]bool{
	"POST /api/v1/policies/plan":                 true,
	"POST /api/v1/policies/simulate":             true,
	"POST /api/v1/policies/build":                true,
	"POST /api/v1/watchlist/match":               true,
	"POST /api/v1/intel/preview":                 true,
	"POST /api/v1/ebpf/denysets/plan":            true,
	"POST /api/v1/ebpf/deny/preview":             true,
	"POST /api/v1/ebpf/deny/preview-history":     true,
	"POST /api/v1/ebpf/scope/preview":            true,
	"POST /api/v1/ebpf/netpol/default-deny/plan": true,
	"POST /api/v1/investigate/connection":        true,
	"POST /api/v1/incident/verify":               true,
	"POST /api/v1/incident/report":               true,
}

// viewerPOSTUnscoped is the part of viewerPOST that a namespace-, cluster- or
// tenant-scoped credential may not call. These answer from every agent's counters
// or the whole flow log and return workload identities (namespace, pod, node), and
// their handlers do not filter by the caller's scope, so a viewer scoped to one
// namespace could read the others'. An unscoped viewer keeps them.
var viewerPOSTUnscoped = map[string]bool{
	"POST /api/v1/watchlist/match":           true,
	"POST /api/v1/ebpf/deny/preview":         true,
	"POST /api/v1/ebpf/deny/preview-history": true,
	"POST /api/v1/ebpf/scope/preview":        true,
	// Evaluates every observed edge of every workload whose labels match the
	// candidate selector, in any namespace, and names source and target.
	"POST /api/v1/policies/simulate": true,
	// Matches the selector against every pod in the cluster and reports how
	// many matched and whether allow rules cover them.
	"POST /api/v1/ebpf/netpol/default-deny/plan": true,
	// Previews every rule against every agent's counters in every namespace
	// (hit count, packets, bytes) and diffs against all current leases.
	"POST /api/v1/ebpf/denysets/plan": true,
}

// scopeFilteredGET lists reads whose handler itself keeps a scoped caller
// inside its scope: it filters records to the caller's namespaces, refuses a
// namespace outside them, or checks that the cluster and tenant scope covers
// this controller. A read route belongs here only once its handler does that.
var scopeFilteredGET = map[string]bool{
	"GET /api/v1/pods": true,
	"GET /api/v1/vms":  true,
	"GET /api/v1/workloads/{kind}/{namespace}/{name}": true,
	"GET /api/v1/policies":                            true,
	"GET /api/v1/policies/history":                    true,
	"GET /api/v1/investigate/connection":              true,
	"GET /api/v1/flows/history":                       true,
	"GET /api/v1/fleet/flows/history":                 true,
	"GET /api/v1/export/flows":                        true,
	"GET /api/v1/export/blocks":                       true,
	"GET /api/v1/export/flow-summary":                 true,
	"GET /api/v1/security/beacons":                    true,
	"GET /api/v1/insights/netpol-coverage":            true,
	"GET /api/v1/insights/dependency-drift":           true,
	"GET /api/v1/insights/volume-shift":               true,
	"GET /api/v1/insights/tls-posture":                true,
	"GET /api/v1/l7/red":                              true,
	"GET /api/v1/tetragon/events":                     true,
}

// scopeNeutralGET lists reads that return nothing about any workload, node or
// rule, so every principal may call them whatever its scope.
var scopeNeutralGET = map[string]bool{
	"GET /api/v1/whoami": true,
}

// handlerChecksController lists scope-open reads that decide for themselves
// whether the caller's cluster and tenant scope covers this controller,
// because part of their answer comes from peers. Every other scope-open read is
// refused up front when the scope excludes this controller.
var handlerChecksController = map[string]bool{
	"GET /api/v1/whoami":              true,
	"GET /api/v1/fleet/flows/history": true,
}

// requiresUnrestricted reports whether the route pattern is closed to scoped
// principals, whatever their role. It is default-deny: admin-only routes,
// packet captures and every state-changing route (rules, leases, captures and
// baselines are not bound to a namespace, cluster or tenant) are closed, and a
// read is open to a scoped caller only when it is listed in scopeFilteredGET
// or scopeNeutralGET. A route nobody has classified therefore refuses scoped
// callers until its handler filters. The compute-only POSTs stay open, except the ones in viewerPOSTUnscoped.
func requiresUnrestricted(pattern string) bool {
	if adminOnly[pattern] || operatorGET[pattern] {
		return true
	}
	switch method, _, _ := strings.Cut(pattern, " "); method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return !scopeFilteredGET[pattern] && !scopeNeutralGET[pattern]
	}
	return !viewerPOST[pattern] || viewerPOSTUnscoped[pattern]
}

// controllerOutsideScope reports whether the principal's cluster or tenant
// scope excludes this controller, in which case none of its data is in scope.
func controllerOutsideScope(p principal) bool {
	return (len(p.Clusters) > 0 && !p.allowsDim(p.Clusters, localCluster())) ||
		(len(p.Tenants) > 0 && !p.allowsDim(p.Tenants, localTenant()))
}

// requiredRole is the minimum role for the request's matched route.
func requiredRole(r *http.Request) oidcauth.Role {
	pattern := r.Pattern
	if pattern == "" {
		pattern = r.Method + " " + r.URL.Path
	}
	switch {
	case adminOnly[pattern]:
		return oidcauth.RoleAdmin
	case operatorGET[pattern]:
		return oidcauth.RoleOperator
	case viewerPOST[pattern]:
		return oidcauth.RoleViewer
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return oidcauth.RoleViewer
	default:
		return oidcauth.RoleOperator
	}
}

// principal is the authenticated caller of a request.
type principal struct {
	kind string // "apikey", "chatops", "oidc", "service"
	name string // audit identity; meaningful for "oidc" and "service"
	role oidcauth.Role
	// Scopes: empty means unrestricted on that dimension.
	Namespaces []string
	Clusters   []string
	Tenants    []string
	// denyAll marks an authenticated caller with no access at all (an OIDC
	// token without a scope claim while NETRA_OIDC_REQUIRE_SCOPE is on).
	denyAll bool
	// expires is the last instant the credential is accepted; zero for static
	// keys, which do not expire. Long-lived sessions must end by then.
	expires time.Time
}

type principalKey struct{}

func withPrincipal(ctx context.Context, p principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func principalFrom(ctx context.Context) (principal, bool) {
	p, ok := ctx.Value(principalKey{}).(principal)
	return p, ok
}

// verifiedActor returns the audit identity for callers Netra itself
// authenticated as a person. The X-Netra-Actor header is client-supplied and
// unverified, so it must never override this.
func verifiedActor(r *http.Request) (string, bool) {
	if p, ok := principalFrom(r.Context()); ok && (p.kind == "oidc" || p.kind == "service") {
		return p.name, true
	}
	return "", false
}

type authResult int

const (
	authOK          authResult = iota
	authDenied                 // 401: no or invalid credentials
	authForbidden              // 403: valid token, no Netra role
	authUnavailable            // 503: IdP keys unreachable
	authBusy                   // 503: too many service-credential hashes already running
)

// authenticate resolves the caller from the bearer credential. Static keys
// are compared first, in constant time; scoped service credentials next;
// only a token shaped like a JWT is sent to the OIDC verifier.
func (s *Server) authenticate(r *http.Request) (principal, authResult) {
	tok := bearer(r)
	if tok == "" && s.sessionValid(r) {
		tok = s.apiKey
	}
	if s.apiKey != "" && secureEq(tok, s.apiKey) {
		return principal{kind: "apikey", role: oidcauth.RoleAdmin}, authOK
	}
	if s.chatopsAPIKey != "" && secureEq(tok, s.chatopsAPIKey) {
		return principal{kind: "chatops", role: oidcauth.RoleAdmin}, authOK
	}
	// A token shaped like a JWT is verified first when OIDC is configured:
	// that is cheap, while every service credential costs a bcrypt compare. A
	// token that does not verify still gets the service credentials (a key may
	// happen to look like a JWT), and only then is the OIDC outcome reported.
	oidcRes := authDenied
	if s.oidc != nil && oidcauth.Looks(tok) {
		id, err := s.oidc.Verify(r.Context(), tok)
		switch {
		case err == nil:
			return principal{
				kind: "oidc", name: id.Name, role: id.Role,
				Namespaces: id.Namespaces, Clusters: id.Clusters, Tenants: id.Tenants,
				denyAll: id.NoAccess,
				expires: id.Expires,
			}, authOK
		case errors.Is(err, oidcauth.ErrNoRole):
			oidcRes = authForbidden
		case errors.Is(err, oidcauth.ErrKeysUnavailable):
			oidcRes = authUnavailable
		default:
			// The reason (expired, wrong audience, bad signature) stays in the
			// log; the client only learns that the token was not accepted.
			if s.log != nil {
				s.log.Debug("oidc token rejected", "error", err)
			}
		}
	}
	switch p, res := s.matchServiceCred(tok); res {
	case credMatch:
		return p, authOK
	case credBusy:
		return principal{}, authBusy
	}
	return principal{}, oidcRes
}

// closeAtTokenExpiry ends a long-lived session (a shell, a log follow, a VM
// display, a capture view) when the credential that opened it stops being valid.
// Authentication happens once, when the request arrives, so without this a
// session would outlive its token for as long as the connection stayed up. It
// calls closeFn at that instant and returns a func that cancels the watch; call
// it when the session ends first. Credentials that do not expire (static keys,
// an open development server) get a no-op.
func (s *Server) closeAtTokenExpiry(r *http.Request, closeFn func()) (stop func()) {
	p, ok := principalFrom(r.Context())
	if !ok || p.expires.IsZero() {
		return func() {}
	}
	t := time.AfterFunc(time.Until(p.expires), func() {
		if s.log != nil {
			s.log.Info("closing a session: the sign-in token expired", "identity", p.name, "path", r.URL.Path)
		}
		closeFn()
	})
	return func() { t.Stop() }
}

// authRequired reports whether any credential is needed at all. With no API
// key, no OIDC and no service credentials the server is in explicit
// development mode and open.
func (s *Server) authRequired() bool {
	return s.apiKey != "" || s.oidc != nil || len(s.serviceCreds) > 0
}

// WithOIDC enables OIDC/JWT bearer authentication alongside the static keys.
func (s *Server) WithOIDC(v *oidcauth.Verifier) *Server {
	s.oidc = v
	return s
}

// metricsAuth guards /metrics only when NETRA_METRICS_TOKEN is set, so
// existing unauthenticated scrapes keep working until an operator opts in.
// Accepted: the dedicated token, or any valid API credential with at least
// viewer. The token is read from the Authorization header only, never from a
// query string that scrapers and proxies would log.
func (s *Server) metricsAuth(next http.Handler) http.Handler {
	if s.metricsToken == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hdr := headerBearer(r); hdr != "" {
			if secureEq(hdr, s.metricsToken) {
				next.ServeHTTP(w, r)
				return
			}
			// Scraped series span every workload, so a scoped credential is not enough.
			if p, res := s.authenticate(r); res == authOK && p.role.AtLeast(oidcauth.RoleViewer) && p.Unrestricted() {
				next.ServeHTTP(w, r)
				return
			}
		}
		s.metricsData.authFailures.Add(1)
		w.Header().Set("WWW-Authenticate", `Bearer realm="netra-metrics"`)
		errorJSON(w, http.StatusUnauthorized, "metrics token required")
	})
}

func headerBearer(r *http.Request) string {
	v := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
		return strings.TrimSpace(v[7:])
	}
	return ""
}

// whoami reports the caller's resolved identity and role.
func (s *Server) whoami(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"authRequired": s.authRequired(), "oidcEnabled": s.oidc != nil}
	if p, ok := principalFrom(r.Context()); ok {
		out["kind"], out["role"] = p.kind, p.role.String()
		if p.name != "" {
			out["identity"] = p.name
		}
		if !p.expires.IsZero() {
			out["expiresAt"] = p.expires.UTC().Format(time.RFC3339)
		}
		if len(p.Namespaces) > 0 {
			out["namespaces"] = p.Namespaces
		}
		if len(p.Clusters) > 0 {
			out["clusters"] = p.Clusters
		}
		if len(p.Tenants) > 0 {
			out["tenants"] = p.Tenants
		}
		out["scoped"] = !p.Unrestricted()
		if p.denyAll {
			out["noAccess"] = true
		}
	} else {
		out["kind"], out["role"] = "anonymous", oidcauth.RoleAdmin.String()
		out["scoped"] = false
	}
	writeJSON(w, http.StatusOK, out)
}
