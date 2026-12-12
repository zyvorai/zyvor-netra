package workload

import (
	"github.com/zyvorai/netra/internal/cgroupmeta"
	"github.com/zyvorai/netra/internal/models"
	"testing"
)

func TestResolveNamespaceAndLabels(t *testing.T) {
	cgs := map[uint64]cgroupmeta.Identity{42: {CgroupID: 42, PodUID: "u1", ContainerID: "c1", Path: "/cg/pod"}}
	pods := []models.WorkloadIdentity{{UID: "u1", Namespace: "payments", Pod: "api-1", WorkloadKind: "ReplicaSet", WorkloadName: "api-7d9", Labels: map[string]string{"app": "api"}}}
	resolved, selected := Resolve(cgs, pods, []models.EBPFWorkloadScope{{Namespace: "payments", Labels: map[string]string{"app": "api"}}})
	if resolved[42].Pod != "api-1" || resolved[42].ContainerID != "c1" {
		t.Fatalf("resolved=%#v", resolved[42])
	}
	if _, ok := selected[42]; !ok {
		t.Fatal("expected cgroup 42 selected")
	}
}

func TestMatchRejectsEmptyScope(t *testing.T) {
	if Match(models.EBPFWorkloadScope{}, models.WorkloadIdentity{Namespace: "default"}) {
		t.Fatal("empty scope must never match")
	}
}

func identity(uid string, id uint64) cgroupmeta.Identity {
	return cgroupmeta.Identity{CgroupID: id, PodUID: uid, ContainerID: "c", Path: "/cg"}
}

// A scope that names a cgroup and a namespace must not select that cgroup
// when it belongs to another namespace: the id used to win and widen it.
func TestCgroupScopeWithNamespaceDoesNotWidenEnforcement(t *testing.T) {
	cgs := map[uint64]cgroupmeta.Identity{7: identity("u1", 7)}
	pods := []models.WorkloadIdentity{{UID: "u1", Namespace: "other", Pod: "p"}}
	_, sel := Resolve(cgs, pods, []models.EBPFWorkloadScope{{CgroupID: 7, Namespace: "payments"}})
	if _, ok := sel[7]; ok {
		t.Fatal("cgroup in namespace other was selected by a payments scope")
	}
	_, sel = Resolve(cgs, pods, []models.EBPFWorkloadScope{{CgroupID: 7, Namespace: "other"}})
	if _, ok := sel[7]; !ok {
		t.Fatal("cgroup and namespace agree, should select")
	}
}

func TestBareCgroupScopeSelectsUnknownCgroups(t *testing.T) {
	_, sel := Resolve(nil, nil, []models.EBPFWorkloadScope{{CgroupID: 99}})
	if _, ok := sel[99]; !ok {
		t.Fatal("a systemd unit scoped by id alone must be selected")
	}
	_, sel = Resolve(nil, nil, []models.EBPFWorkloadScope{{CgroupID: 99, Namespace: "payments"}})
	if len(sel) != 0 {
		t.Fatalf("narrowed scope for a cgroup with no identity selected %v", sel)
	}
}

func TestPodWithoutUIDDoesNotClaimNonPodCgroups(t *testing.T) {
	cgs := map[uint64]cgroupmeta.Identity{5: identity("", 5)}
	pods := []models.WorkloadIdentity{{UID: "", Namespace: "payments", Pod: "ghost"}}
	res, sel := Resolve(cgs, pods, []models.EBPFWorkloadScope{{Namespace: "payments"}})
	if res[5].Pod != "" || len(sel) != 0 {
		t.Fatalf("resolved=%+v selected=%v", res[5], sel)
	}
}

func TestResolveUIDCaseAndMatchFields(t *testing.T) {
	cgs := map[uint64]cgroupmeta.Identity{3: identity("ABC-1", 3)}
	pods := []models.WorkloadIdentity{{UID: "abc-1", Namespace: "n", Pod: "p", WorkloadKind: "Deployment", WorkloadName: "api", Labels: map[string]string{"app": "api"}}}
	res, _ := Resolve(cgs, pods, nil)
	if res[3].Pod != "p" || res[3].CgroupID != 3 {
		t.Fatalf("UID match is case-insensitive: %+v", res[3])
	}
	w := res[3]
	for name, c := range map[string]struct {
		s    models.EBPFWorkloadScope
		want bool
	}{
		"kind case-insensitive": {models.EBPFWorkloadScope{WorkloadKind: "deployment"}, true},
		"name exact":            {models.EBPFWorkloadScope{WorkloadName: "api"}, true},
		"name mismatch":         {models.EBPFWorkloadScope{WorkloadName: "API"}, false},
		"pod mismatch":          {models.EBPFWorkloadScope{Pod: "q"}, false},
		"label mismatch":        {models.EBPFWorkloadScope{Labels: map[string]string{"app": "db"}}, false},
		"all fields":            {models.EBPFWorkloadScope{Namespace: "n", Pod: "p", WorkloadKind: "Deployment", WorkloadName: "api", Labels: map[string]string{"app": "api"}}, true},
	} {
		if got := Match(c.s, w); got != c.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
	if Match(models.EBPFWorkloadScope{Labels: map[string]string{"a": "b"}}, models.WorkloadIdentity{}) {
		t.Error("labels against a workload with none must not match")
	}
}

func TestSortedIsOrdered(t *testing.T) {
	got := Sorted(map[uint64]models.WorkloadIdentity{
		3: {Namespace: "b", Pod: "x", CgroupID: 3}, 1: {Namespace: "a", Pod: "z", CgroupID: 1},
		2: {Namespace: "a", Pod: "y", CgroupID: 2}, 4: {Namespace: "a", Pod: "y", CgroupID: 1},
	})
	want := [][3]any{{"a", "y", uint64(1)}, {"a", "y", uint64(2)}, {"a", "z", uint64(1)}, {"b", "x", uint64(3)}}
	for i, w := range want {
		if got[i].Namespace != w[0] || got[i].Pod != w[1] || got[i].CgroupID != w[2] {
			t.Fatalf("position %d: %+v, want %v", i, got[i], w)
		}
	}
}
