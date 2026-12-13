// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A path argument that was missing or not a string used to become an empty
// path segment, so the call hit a different route than the one named.
func TestPathParamMustBePresent(t *testing.T) {
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Write([]byte(`{}`))
	}))
	defer ts.Close()
	c := testClient(t, ts)

	for _, args := range []map[string]any{{}, {"id": ""}, {"id": nil}, {"id": []any{"x"}}, {"id": true}} {
		res := callTool(t, c, false, "netra_capture_context", args)
		if !res.IsError || !strings.Contains(res.Content[0].Text, "id") {
			t.Errorf("args %v: want an error naming id, got %+v", args, res)
		}
	}
	if len(paths) != 0 {
		t.Fatalf("requests reached the controller: %v", paths)
	}

	// A number is a fair way to pass an id; it is not silently dropped.
	if res := callTool(t, c, false, "netra_capture_context", map[string]any{"id": 7}); res.IsError {
		t.Fatalf("numeric id: %+v", res)
	}
	if len(paths) != 1 || paths[0] != "/api/v1/capture/artifacts/7/context" {
		t.Fatalf("paths = %v", paths)
	}
}

// url.PathEscape leaves "." and ".." alone, so a prompt-injected node or id of
// ".." walked the call out of its route (DELETE /api/v1/vms/../capture).
func TestPathParamRejectsDotSegments(t *testing.T) {
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		w.Write([]byte(`{}`))
	}))
	defer ts.Close()
	c := testClient(t, ts)
	for _, v := range []string{"..", "."} {
		res := callTool(t, c, true, "netra_capture_stop", map[string]any{"node": v})
		if !res.IsError {
			t.Errorf("node %q: want an error, got %+v", v, res)
		}
	}
	if len(paths) != 0 {
		t.Fatalf("requests reached the controller: %v", paths)
	}
}
