//go:build linux

// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

// The whole agent against a real kernel: real BPF objects, programs attached to
// a scratch cgroup and veth, a controller served by this test, and connections
// made by a child process inside the cgroup. It checks what the datapath does,
// not what the agent wrote.
//
// Needs root, cgroup v2, a BPF filesystem, iproute2 and the compiled objects:
//
//	NETRA_LIVE_BPF_DIR=/tmp/obj sudo -E go test -run TestLiveAgent ./internal/agent
//
// scripts/ci-ebpf-tests.sh builds the objects and runs it.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/zyvorai/netra/internal/models"
)

const dialEnv = "NETRA_TEST_DIAL"

// TestLiveDialHelper is the child process: it dials once and exits 0 when the
// connection is made.
func TestLiveDialHelper(t *testing.T) {
	addr := os.Getenv(dialEnv)
	if addr == "" {
		t.Skip("child process of TestLiveAgent")
	}
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		os.Exit(3)
	}
	_ = c.SetDeadline(time.Now().Add(time.Second))
	_ = tls.Client(c, &tls.Config{ServerName: "live.netra.test", InsecureSkipVerify: true}).Handshake()
	_ = c.Close()
	os.Exit(0)
}

type liveController struct {
	mu     sync.Mutex
	cfg    models.EBPFFastPathConfig
	down   bool
	report models.AgentReport
	n      int
	frames int
	blocks []models.FastPathEvent
}

func (c *liveController) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	down := c.down
	c.mu.Unlock()
	if down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	switch r.URL.Path {
	case "/api/v1/ebpf/config":
		c.mu.Lock()
		defer c.mu.Unlock()
		_ = json.NewEncoder(w).Encode(c.cfg)
	case "/api/v1/agents/report":
		var rep models.AgentReport
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		c.report, c.n = rep, c.n+1
		for _, e := range rep.Events {
			if e.Action == "blocked" {
				c.blocks = append(c.blocks, e)
			}
		}
	case "/api/v1/agents/capture/stream":
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
			c.mu.Lock()
			c.frames++
			c.mu.Unlock()
		}
	default:
		http.NotFound(w, r)
	}
}

// publish changes the config and waits until a report shows it was applied:
// two further reports, since one may already be in flight.
func (c *liveController) publish(t *testing.T, edit func(*models.EBPFFastPathConfig)) {
	t.Helper()
	c.mu.Lock()
	edit(&c.cfg)
	c.cfg.Revision++
	c.mu.Unlock()
	c.waitReports(t, 2)
}

func (c *liveController) waitReports(t *testing.T, more int) {
	t.Helper()
	c.mu.Lock()
	want := c.n + more
	c.mu.Unlock()
	eventually(t, 30*time.Second, "agent report", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.n >= want
	})
}

func (c *liveController) latest() models.AgentReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.report
}

func eventually(t *testing.T, within time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(within); !ok(); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func ip(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %v: %v: %s", args, err, out)
	}
}

func TestLiveAgent(t *testing.T) {
	objects := os.Getenv("NETRA_LIVE_BPF_DIR")
	if objects == "" {
		t.Skip("NETRA_LIVE_BPF_DIR not set")
	}
	if os.Geteuid() != 0 {
		t.Fatal("needs root")
	}
	cgroup, err := os.MkdirTemp("/sys/fs/cgroup", "netra-live-")
	if err != nil {
		t.Fatal(err)
	}
	// Named as a pod cgroup: netpol selectors only see those.
	workloadDir := filepath.Join(cgroup, "pod0123456789abcdef0123456789abcdef")
	pins, err := os.MkdirTemp("/sys/fs/bpf", "netra-live-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(pins)
		_ = os.Remove(workloadDir)
		_ = os.Remove(cgroup)
	})
	if err := os.Mkdir(workloadDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(workloadDir, &st); err != nil {
		t.Fatal(err)
	}
	cgroupID := st.Ino
	cgroupFD, err := os.Open(workloadDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cgroupFD.Close() })

	ip(t, "link", "add", "ntrlive0", "type", "veth", "peer", "name", "ntrlive1")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "ntrlive0").Run() })
	ip(t, "addr", "add", "10.213.77.1/24", "dev", "ntrlive0")
	ip(t, "link", "set", "ntrlive0", "up")
	ip(t, "link", "set", "ntrlive1", "up")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.SetDeadline(time.Now().Add(time.Second))
				_, _ = c.Read(make([]byte, 1024))
				_ = c.Close()
			}()
		}
	}()
	connects := func() bool {
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestLiveDialHelper$")
		cmd.Env = append(os.Environ(), dialEnv+"="+listener.Addr().String())
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cgroupFD.Fd())}
		err := cmd.Run()
		if exit, ok := err.(*exec.ExitError); err != nil && (!ok || exit.ExitCode() != 3) {
			t.Fatalf("dial helper: %v", err)
		}
		return err == nil
	}

	ctl := &liveController{cfg: models.EBPFFastPathConfig{Revision: 1, Mode: "observe"}}
	server := httptest.NewServer(ctl)
	t.Cleanup(server.Close)

	for name, file := range map[string]string{
		"NETRA_BPF_OBJECT": "netra_tc", "NETRA_BPF_EDGE_OBJECT": "netra_edge_intel", "NETRA_BPF_CAPTURE_OBJECT": "netra_capture",
		"NETRA_BPF_TLSFP_OBJECT": "netra_tlsfp", "NETRA_BPF_TCPEVENTS_OBJECT": "netra_tcpevents", "NETRA_BPF_DROPINFO_OBJECT": "netra_dropinfo",
		"NETRA_BPF_NODEISO_OBJECT": "netra_nodeiso", "NETRA_BPF_L7SAMPLE_OBJECT": "netra_l7sample",
	} {
		t.Setenv(name, filepath.Join(objects, file+".o"))
	}
	for name, value := range map[string]string{
		"NETRA_SERVER": server.URL, "NETRA_BPF_PIN": pins, "NETRA_CGROUP_PATH": cgroup, "NODE_NAME": "live",
		"NETRA_INTERFACES": "ntrlive0", "NETRA_XDP_INTERFACES": "ntrlive1", "NETRA_XDP_SHIELD": "true",
		"NETRA_PROCMETA_ENABLED": "true", "NETRA_L7_SAMPLE": "auto", "NETRA_CGROUP_SCAN_INTERVAL": "1s",
		// No failsafe: what lifts enforcement below is the lease itself.
		"NETRA_FAILSAFE_AFTER": "0",
		// A required sensor that does not attach fails the test, not silently.
		"NETRA_TCX": "required", "NETRA_CAPTURE": "required", "NETRA_EDGE_INTEL": "required",
		"NETRA_TLSFP": "required", "NETRA_NODE_ISOLATION": "required",
		// Its verifier acceptance varies by kernel and nothing here needs it.
		"NETRA_L7": "auto",
	} {
		t.Setenv(name, value)
	}

	logs := io.Discard
	if testing.Verbose() {
		logs = os.Stderr
	}
	a := New(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("Run did not return after cancel")
		}
	}
	t.Cleanup(stop)
	ctl.waitReports(t, 1)

	lease := func(d time.Duration) *time.Time { u := time.Now().Add(d); return &u }
	deny := func(c *models.EBPFFastPathConfig) { c.BlockedIPv4 = []string{"127.0.0.1"} }

	// Observe: a staged deny changes nothing.
	ctl.publish(t, deny)
	if !connects() {
		t.Fatal("observe mode blocked a connection")
	}
	ctl.waitReports(t, 2)
	rep := ctl.latest()
	if len(rep.MissingMaps) != 0 {
		t.Errorf("missing maps: %v", rep.MissingMaps)
	}
	if len(rep.Stats) == 0 || len(rep.TCPHealth) == 0 || len(rep.ProcessMeta) == 0 {
		t.Errorf("report after a connection: stats=%d tcpHealth=%d processMeta=%d", len(rep.Stats), len(rep.TCPHealth), len(rep.ProcessMeta))
	}

	// Enforce: the same deny blocks, and the block is reported.
	ctl.publish(t, func(c *models.EBPFFastPathConfig) { c.Mode, c.EnforceUntil = "enforce", lease(time.Hour) })
	if connects() {
		t.Fatal("enforce mode let a denied destination through")
	}
	eventually(t, 15*time.Second, "a blocked event", func() bool {
		ctl.mu.Lock()
		defer ctl.mu.Unlock()
		return len(ctl.blocks) > 0
	})

	// An exe-hash deny applies to a process started after the config was
	// published (the helper is new on every call).
	ctl.publish(t, func(c *models.EBPFFastPathConfig) {
		c.BlockedIPv4 = nil
		c.BlockedExeHashes = []string{fileSHA256(t, "/proc/self/exe")}
	})
	// One process that lives across a rescan, then checks that it is denied.
	sleeper := exec.Command("/proc/self/exe", "-test.run=^TestLiveSleeper$")
	sleeper.Env = append(os.Environ(), dialEnv+"Later="+listener.Addr().String())
	sleeper.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cgroupFD.Fd())}
	if err := sleeper.Run(); err == nil {
		t.Fatal("a process started after the exe-hash deny connected")
	} else if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 3 {
		t.Fatalf("sleeper: %v", err)
	}
	ctl.publish(t, func(c *models.EBPFFastPathConfig) { c.BlockedExeHashes = nil })
	if !connects() {
		t.Fatal("still blocked after the denies were removed")
	}

	// Capture on the eBPF backend streams frames to the controller.
	ctl.publish(t, func(c *models.EBPFFastPathConfig) {
		c.DesiredCapture = &models.CaptureSpec{ExpiresAt: time.Now().Add(time.Minute).UTC(), SnapLen: 128, MaxPPS: 100}
	})
	eventually(t, 15*time.Second, "captured frames", func() bool {
		_ = exec.Command("ping", "-c", "1", "-W", "1", "-I", "ntrlive0", "10.213.77.2").Run()
		ctl.mu.Lock()
		defer ctl.mu.Unlock()
		return ctl.frames > 0
	})
	ctl.publish(t, func(c *models.EBPFFastPathConfig) { c.DesiredCapture = nil })

	// Default-deny blocks in any mode. With the controller gone the node must
	// lift it when its lease ends.
	setDown := func(v bool) {
		ctl.mu.Lock()
		ctl.down = v
		ctl.mu.Unlock()
	}
	ctl.publish(t, func(c *models.EBPFFastPathConfig) {
		c.Mode, c.EnforceUntil = "observe", nil
		c.NetPolV2Enabled = true
		c.NetPolDefaultDenies = []models.NetPolDefaultDeny{{Selector: models.EBPFWorkloadScope{CgroupID: cgroupID}, EnabledUntil: lease(25 * time.Second)}}
	})
	if connects() {
		t.Fatal("default-deny let a connection through")
	}
	setDown(true)
	eventually(t, 45*time.Second, "the default-deny lease to expire with the controller down", connects)
	setDown(false)

	// The same for the enforce lease.
	ctl.publish(t, func(c *models.EBPFFastPathConfig) {
		c.NetPolV2Enabled, c.NetPolDefaultDenies = false, nil
		c.Mode, c.EnforceUntil = "enforce", lease(25*time.Second)
		deny(c)
	})
	if connects() {
		t.Fatal("enforce mode let a denied destination through")
	}
	setDown(true)
	eventually(t, 45*time.Second, "the enforce lease to expire with the controller down", connects)
	setDown(false)
	ctl.waitReports(t, 1)
	stop()
}

// TestLiveSleeper is a child that connects only after the agent has had time to
// rescan processes.
func TestLiveSleeper(t *testing.T) {
	addr := os.Getenv(dialEnv + "Later")
	if addr == "" {
		t.Skip("child process of TestLiveAgent")
	}
	time.Sleep(8 * time.Second)
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		os.Exit(3)
	}
	_ = c.Close()
	os.Exit(0)
}
