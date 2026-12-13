package cgroupmeta

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPodUIDSystemd(t *testing.T) {
	got := podUID("kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_5678_9abc_123456789abc.slice/cri-containerd-abcdef0123456789.scope")
	want := "12345678-1234-5678-9abc-123456789abc"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestContainerID(t *testing.T) {
	got := containerID("kubepods/pod12345678-1234-5678-9abc-123456789abc/cri-containerd-abcdef0123456789.scope")
	if got != "abcdef0123456789" {
		t.Fatalf("got %q", got)
	}
}

func TestContainerIDLayouts(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for name, c := range map[string]struct{ path, want string }{
		"systemd containerd": {"kubepods.slice/kubepods-pod1234567812345678.slice/cri-containerd-" + id + ".scope", id},
		"systemd crio":       {"kubepods.slice/x.slice/crio-" + id + ".scope", id},
		"systemd docker":     {"kubepods.slice/x.slice/docker-" + id + ".scope", id},
		"upper case":         {"a/b/cri-containerd-ABCDEF0123456789.scope", "abcdef0123456789"},
		// With the cgroupfs driver the directory is the bare container ID; the
		// pattern for it used to require a slash that the base name never has.
		"cgroupfs bare id":          {"kubepods/burstable/pod12345678-1234-5678-9abc-123456789abc/" + id, id},
		"pod directory":             {"kubepods/burstable/pod12345678-1234-5678-9abc-123456789abc", ""},
		"conmon is not a container": {"a/crio-conmon-" + id + ".scope", ""},
		"short hex dir":             {"a/abc123", ""},
	} {
		if got := containerID(c.path); got != c.want {
			t.Errorf("%s: got %q want %q", name, got, c.want)
		}
	}
}

func TestPodUIDLayouts(t *testing.T) {
	for name, c := range map[string]struct{ path, want string }{
		"cgroupfs":       {"kubepods/burstable/pod12345678-1234-5678-9abc-123456789abc/abcdef", "12345678-1234-5678-9abc-123456789abc"},
		"upper case":     {"kubepods/pod12345678-1234-5678-9ABC-123456789ABC", "12345678-1234-5678-9abc-123456789abc"},
		"no pod":         {"kubepods.slice/kubepods-burstable.slice", ""},
		"system service": {"system.slice/sshd.service", ""},
		"too short":      {"kubepods/pod1234", ""},
		"podman libpod":  {"machine.slice/libpod-0123456789abcdef.scope", ""},
	} {
		if got := podUID(c.path); got != c.want {
			t.Errorf("%s: got %q want %q", name, got, c.want)
		}
	}
}

// Scan reports each pod and container directory under its inode, which is the
// cgroup id on cgroup v2, and skips directories that are not pods.
func TestScanFindsPodAndContainerDirectories(t *testing.T) {
	root := t.TempDir()
	uid := "12345678-1234-5678-9abc-123456789abc"
	id := "0123456789abcdef0123456789abcdef"
	pod := filepath.Join(root, "kubepods", "burstable", "pod"+uid)
	ctr := filepath.Join(pod, id)
	other := filepath.Join(root, "system.slice", "sshd.service")
	for _, d := range []string{ctr, other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	var podSeen, ctrSeen bool
	for _, idn := range got {
		if idn.PodUID != uid {
			t.Fatalf("unexpected identity %+v", idn)
		}
		switch idn.Path {
		case pod:
			podSeen = idn.ContainerID == ""
		case ctr:
			ctrSeen = idn.ContainerID == id
		}
	}
	if !podSeen || !ctrSeen || len(got) != 2 {
		t.Fatalf("pod=%v container=%v n=%d: %+v", podSeen, ctrSeen, len(got), got)
	}
}

func TestScanOfAMissingRootIsAnError(t *testing.T) {
	if _, err := Scan(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("a missing root must be reported")
	}
}
