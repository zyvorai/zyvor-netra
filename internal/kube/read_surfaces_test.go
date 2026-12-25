// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package kube

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fake(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return NewForTesting(s.URL, s.Client())
}

// A cluster without KubeVirt is not an error; a cluster that refuses is.
func TestVMReadsWithAndWithoutKubeVirt(t *testing.T) {
	missing := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "the server could not find the requested resource", http.StatusNotFound)
	})
	vms, available, err := missing.ListVMs(context.Background(), "")
	if err != nil || available || len(vms) != 0 {
		t.Fatalf("list without KubeVirt: %v %v %v", vms, available, err)
	}
	if vm, available, err := missing.GetVMI(context.Background(), "a", "b"); err != nil || available || vm != nil {
		t.Fatalf("get without KubeVirt: %v %v %v", vm, available, err)
	}
	denied := fake(t, func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "forbidden", http.StatusForbidden) })
	if _, _, err := denied.ListVMs(context.Background(), "a"); err == nil {
		t.Fatal("a refused list must not look like an empty cluster")
	}
	if _, _, err := denied.GetVMI(context.Background(), "a", "b"); err == nil {
		t.Fatal("a refused get must be an error")
	}
}

func TestVMReadsJoinTheirLauncherPod(t *testing.T) {
	const vmi = `{"metadata":{"name":"db","namespace":"shop"},"status":{"phase":"Running"}}`
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apis/kubevirt.io/v1/namespaces/shop/virtualmachineinstances":
			_, _ = io.WriteString(w, `{"items":[`+vmi+`]}`)
		case "/apis/kubevirt.io/v1/namespaces/shop/virtualmachineinstances/db":
			_, _ = io.WriteString(w, vmi)
		case "/api/v1/namespaces/shop/pods":
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"virt-launcher-db2-x","namespace":"shop"}},
				{"metadata":{"name":"virt-launcher-db-x","namespace":"shop","labels":{"app":"db"}},"spec":{"nodeName":"n1"},"status":{"podIP":"10.0.0.5"}}]}`)
		default:
			t.Errorf("unexpected %s", r.URL.Path)
		}
	})
	vms, _, err := c.ListVMs(context.Background(), "shop")
	if err != nil || len(vms) != 1 {
		t.Fatal(vms, err)
	}
	one, _, err := c.GetVMI(context.Background(), "shop", "db")
	if err != nil {
		t.Fatal(err)
	}
	for _, vm := range []struct{ pod, ip, node, app string }{
		{vms[0].PodName, vms[0].PodIP, vms[0].Node, vms[0].Labels["app"]},
		{one.PodName, one.PodIP, one.Node, one.Labels["app"]},
	} {
		if vm.pod != "virt-launcher-db-x" || vm.ip != "10.0.0.5" || vm.node != "n1" || vm.app != "db" {
			t.Fatalf("%+v", vm)
		}
	}
}

func TestEnvPatchRequest(t *testing.T) {
	var got string
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.URL.EscapedPath() + " " + r.Header.Get("Content-Type") + " " + string(b)
	})
	if err := c.PatchContainerEnv(context.Background(), "DaemonSets", "ns/x", "netra-agent", "agent", "K", "v"); err != nil {
		t.Fatal(err)
	}
	want := `PATCH /apis/apps/v1/namespaces/ns%2Fx/daemonsets/netra-agent application/strategic-merge-patch+json ` +
		`{"spec":{"template":{"spec":{"containers":[{"env":[{"name":"K","value":"v"}],"name":"agent"}]}}}}`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	got = ""
	for _, bad := range [][]string{{"secrets", "ns", "n", "c", "K"}, {"deployments", "", "n", "c", "K"}, {"deployments", "ns", "n", "c", ""}} {
		if err := c.PatchContainerEnv(context.Background(), bad[0], bad[1], bad[2], bad[3], bad[4], "v"); err == nil || got != "" {
			t.Fatalf("%v reached the API server or passed: %q %v", bad, got, err)
		}
	}
}

// Netra only reads NetworkPolicies, and a failed list is an error rather than
// "no policies".
func TestNetworkPolicyAndPodListsAreReads(t *testing.T) {
	var paths []string
	fail := false
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("write %s %s", r.Method, r.URL.Path)
		}
		if fail {
			http.Error(w, "nope", http.StatusForbidden)
			return
		}
		paths = append(paths, r.URL.Path)
		_, _ = io.WriteString(w, `{"items":[{}]}`)
	})
	for _, ns := range []string{"", "shop"} {
		for _, list := range []func() (int, error){
			func() (int, error) { x, err := c.ListNetworkPolicyItems(context.Background(), ns); return len(x), err },
			func() (int, error) { x, err := c.ListActivePodItems(context.Background(), ns); return len(x), err },
		} {
			if n, err := list(); err != nil || n != 1 {
				t.Fatal(n, err)
			}
		}
	}
	want := "/apis/networking.k8s.io/v1/networkpolicies /api/v1/pods /apis/networking.k8s.io/v1/namespaces/shop/networkpolicies /api/v1/namespaces/shop/pods"
	if got := strings.Join(paths, " "); got != want {
		t.Fatalf("paths %s", got)
	}
	fail = true
	if _, err := c.ListNetworkPolicyItems(context.Background(), ""); err == nil {
		t.Fatal("no error for a refused list")
	}
	if _, err := c.ListActivePodItems(context.Background(), ""); err == nil {
		t.Fatal("no error for a refused list")
	}
}
