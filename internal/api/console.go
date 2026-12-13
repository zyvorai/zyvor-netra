// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/zyvorai/netra/internal/kube"
	"github.com/zyvorai/netra/internal/models"
)

var consoleUpgrader = websocket.Upgrader{
	CheckOrigin:       sameOriginOrListed,
	HandshakeTimeout:  10 * time.Second,
	EnableCompression: false,
}

func (s *Server) requireConsole(w http.ResponseWriter) bool {
	if !s.consoleEnabled {
		errorJSON(w, http.StatusNotFound, "workload console is disabled; set NETRA_WORKLOAD_CONSOLE=true")
		return false
	}
	if s.kube == nil {
		errorJSON(w, http.StatusBadGateway, "the Kubernetes API is not reachable from this controller")
		return false
	}
	return true
}

// auditConsole records that the caller is opening a console: a log stream, a
// shell in a pod, or a VM display. These are the most powerful reads Netra has
// (a shell can do anything the pod can), so the event is written before the
// session opens and the session is refused when it cannot be written, the same
// stance as a lease: no unrecorded access. The returned func records the end of
// the session with its length; call it when the session closes.
func (s *Server) auditConsole(w http.ResponseWriter, r *http.Request, kind, target string, details map[string]any) (end func(), ok bool) {
	if s.store == nil {
		return func() {}, true
	}
	who := actor(r)
	start := time.Now().UTC()
	if err := s.store.AddAudit(models.AuditEvent{At: start, Actor: who, Action: "console." + kind + ".open", Target: target, Details: details}); err != nil {
		if s.log != nil {
			s.log.Error("console not opened: audit event could not be written", "kind", kind, "target", target, "error", err)
		}
		errorJSON(w, http.StatusServiceUnavailable, "the audit log could not be written; the console was not opened")
		return nil, false
	}
	return func() {
		_ = s.store.AddAudit(models.AuditEvent{
			At: time.Now().UTC(), Actor: who, Action: "console." + kind + ".close", Target: target,
			Details: map[string]any{"seconds": int(time.Since(start).Seconds())},
		})
	}, true
}

func (s *Server) streamPodLogs(w http.ResponseWriter, r *http.Request) {
	if !s.requireConsole(w) {
		return
	}
	f, ok := w.(http.Flusher)
	if !ok {
		errorJSON(w, 500, "streaming unsupported")
		return
	}
	ns, name := r.PathValue("namespace"), r.PathValue("name")
	if ns == "" || name == "" {
		errorJSON(w, 400, "namespace and name are required")
		return
	}
	container := strings.TrimSpace(r.URL.Query().Get("container"))
	tail := 500
	if n, err := strconv.Atoi(r.URL.Query().Get("tailLines")); err == nil && n > 0 && n <= 10000 {
		tail = n
	}
	follow := !strings.EqualFold(r.URL.Query().Get("follow"), "false")

	end, ok := s.auditConsole(w, r, "logs", ns+"/"+name, map[string]any{"container": container, "tailLines": tail, "follow": follow})
	if !ok {
		return
	}
	defer end()
	body, err := s.kube.StreamPodLogs(r.Context(), ns, name, container, tail, follow)
	if err != nil {
		errorJSON(w, 502, err.Error())
		return
	}
	defer body.Close()
	var tokenExpired atomic.Bool
	defer s.closeAtTokenExpiry(r, func() { tokenExpired.Store(true); _ = body.Close() })()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	fmt.Fprintf(w, "event: ready\ndata: {\"ok\":true}\n\n")
	f.Flush()

	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		payload, _ := json.Marshal(line)
		fmt.Fprintf(w, "event: log\ndata: %s\n\n", payload)
		f.Flush()
		if r.Context().Err() != nil {
			return
		}
	}
	if tokenExpired.Load() {
		fmt.Fprintf(w, "event: error\ndata: %s\n\n", strconv.Quote("session ended: your sign-in token expired"))
		f.Flush()
	} else if err := sc.Err(); err != nil && r.Context().Err() == nil {
		fmt.Fprintf(w, "event: error\ndata: %s\n\n", strconv.Quote(err.Error()))
		f.Flush()
	}
	fmt.Fprintf(w, "event: done\ndata: {}\n\n")
	f.Flush()
}

func (s *Server) proxyPodExec(w http.ResponseWriter, r *http.Request) {
	if !s.requireConsole(w) {
		return
	}
	ns, name := r.PathValue("namespace"), r.PathValue("name")
	if ns == "" || name == "" {
		errorJSON(w, 400, "namespace and name are required")
		return
	}
	container := strings.TrimSpace(r.URL.Query().Get("container"))
	cmdRaw := strings.TrimSpace(r.URL.Query().Get("command"))
	var command []string
	if cmdRaw == "" {
		command = []string{"/bin/sh"}
	} else {
		command = strings.Fields(cmdRaw)
	}

	// The audit record names the program and how many arguments it got, not the
	// arguments: they can carry a token or a password typed into a one-liner.
	end, ok := s.auditConsole(w, r, "exec", ns+"/"+name, map[string]any{
		"container": container, "program": command[0], "args": len(command) - 1,
	})
	if !ok {
		return
	}
	defer end()

	browser, err := consoleUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer browser.Close()
	browser.SetReadLimit(1 << 20) // keystrokes and resize messages, never bulk data

	kubeConn, err := s.kube.DialPodExec(r.Context(), ns, name, container, command, true)
	if err != nil {
		_ = browser.WriteMessage(websocket.TextMessage, []byte("exec error: "+err.Error()+"\r\n"))
		return
	}
	defer kubeConn.Close()

	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = browser.Close()
			_ = kubeConn.Close()
		})
	}

	defer s.closeAtTokenExpiry(r, func() { closeSessionExpired(browser); closeBoth() })()

	go func() {
		defer closeBoth()
		for {
			mt, data, err := browser.ReadMessage()
			if err != nil {
				return
			}
			if mt == websocket.TextMessage || mt == websocket.BinaryMessage {
				if len(data) > 0 && data[0] == '{' {
					var msg struct {
						Type string `json:"type"`
						Cols uint16 `json:"cols"`
						Rows uint16 `json:"rows"`
					}
					if json.Unmarshal(data, &msg) == nil && msg.Type == "resize" && msg.Cols > 0 && msg.Rows > 0 {
						_ = kubeConn.WriteMessage(websocket.BinaryMessage, kube.EncodeExecResize(msg.Cols, msg.Rows))
						continue
					}
				}
				frame := make([]byte, 1+len(data))
				frame[0] = 0 // stdin
				copy(frame[1:], data)
				if err := kubeConn.WriteMessage(websocket.BinaryMessage, frame); err != nil {
					return
				}
			}
		}
	}()

	for {
		_, data, err := kubeConn.ReadMessage()
		if err != nil {
			closeBoth()
			return
		}
		if len(data) == 0 {
			continue
		}
		switch data[0] {
		case 1, 2: // stdout, stderr
			if err := browser.WriteMessage(websocket.BinaryMessage, data[1:]); err != nil {
				closeBoth()
				return
			}
		case 3: // error stream (often JSON Status)
			_ = browser.WriteMessage(websocket.TextMessage, append([]byte("\r\n[exec] "), data[1:]...))
			closeBoth()
			return
		}
	}
}

func (s *Server) proxyVMVnc(w http.ResponseWriter, r *http.Request) {
	if !s.requireConsole(w) {
		return
	}
	ns, name := r.PathValue("namespace"), r.PathValue("name")
	if ns == "" || name == "" {
		errorJSON(w, 400, "namespace and name are required")
		return
	}

	end, ok := s.auditConsole(w, r, "vnc", ns+"/"+name, nil)
	if !ok {
		return
	}
	defer end()

	browser, err := consoleUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer browser.Close()

	kubeConn, err := s.kube.DialVMIVnc(r.Context(), ns, name)
	if err != nil {
		_ = browser.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseInternalServerErr, err.Error()))
		return
	}
	defer kubeConn.Close()

	defer s.closeAtTokenExpiry(r, func() { closeSessionExpired(browser); _ = browser.Close(); _ = kubeConn.Close() })()

	errc := make(chan struct{}, 2)
	pump := func(dst, src *websocket.Conn) {
		defer func() { errc <- struct{}{} }()
		for {
			mt, data, err := src.ReadMessage()
			if err != nil {
				return
			}
			if err := dst.WriteMessage(mt, data); err != nil {
				return
			}
		}
	}
	go pump(kubeConn, browser)
	go pump(browser, kubeConn)
	<-errc
}

// closeSessionExpired tells the browser why its websocket is closing: policy
// violation (1008), reason "token expired". WriteControl is safe to call while
// the session's own goroutines are writing.
func closeSessionExpired(c *websocket.Conn) {
	_ = c.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "your sign-in token expired"), time.Now().Add(time.Second))
}

// sameOriginOrListed decides whether a websocket handshake may proceed. A
// browser always sends Origin, and the session cookie is SameSite=Strict, which
// does not separate pages that share a site (another app on a sibling host or
// another port of the same address). So only the console's own origin, one in
// NETRA_WS_ALLOWED_ORIGINS (comma-separated, for a console served from another
// address than the API), or a request with no Origin at all (netractl, scripts,
// which do not carry a browser's ambient cookies) is accepted.
func sameOriginOrListed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	if fwd := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); fwd != "" && strings.EqualFold(u.Host, fwd) {
		return true
	}
	for _, allowed := range strings.Split(os.Getenv("NETRA_WS_ALLOWED_ORIGINS"), ",") {
		if allowed = strings.TrimRight(strings.TrimSpace(allowed), "/"); allowed != "" && strings.EqualFold(allowed, origin) {
			return true
		}
	}
	return false
}
