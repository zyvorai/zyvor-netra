// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package netdiag

import (
	"fmt"
	"sort"
	"strings"

	"github.com/zyvorai/netra/internal/models"
)

const (
	maxClusterFindings = 50
	// dnsExpansionMin is a heuristic: a few failed lookups are normal.
	dnsExpansionMin = 10
)

// ServicesWithoutEndpoints reports ClusterIP services whose selector matches no
// pod with a ready container. It needs only the pods and services already
// listed by the controller. The second value is how many more were left out.
func ServicesWithoutEndpoints(services []models.ServiceInfo, pods []models.PodInfo) ([]Finding, int) {
	var out []Finding
	for _, svc := range services {
		if len(svc.Selector) == 0 {
			continue // endpoints are managed by hand or by a controller
		}
		matched, ready := 0, 0
		phases := map[string]int{}
		for _, p := range pods {
			if p.Namespace != svc.Namespace || !selects(svc.Selector, p.Labels) {
				continue
			}
			matched++
			phases[p.Phase]++
			if p.Ready {
				ready++
			}
		}
		if ready > 0 {
			continue
		}
		var sel, states []string
		for k, v := range svc.Selector {
			sel = append(sel, k+"="+v)
		}
		for k, v := range phases {
			states = append(states, fmt.Sprintf("%d %s", v, k))
		}
		sort.Strings(sel)
		sort.Strings(states)
		ns, name, selector := quote(svc.Namespace), quote(svc.Name), quote(strings.Join(sel, ","))
		f := Finding{
			ID: "service-without-endpoints", Severity: SeverityWarning, Area: "service", Subject: svc.Namespace + "/" + svc.Name,
			Title:    "Service " + svc.Namespace + "/" + svc.Name + " has no ready pod",
			Evidence: []string{"selector " + strings.Join(sel, ","), "no pending or running pod matches"},
			Hint:     "Connections to this service are refused or time out. The selector matches nothing: compare it with the labels of the pods you meant, or check that the workload is scaled above zero.",
			Commands: Commands{
				Check:  "kubectl -n " + ns + " get endpointslices -l kubernetes.io/service-name=" + name + "; kubectl -n " + ns + " get pods -l " + selector + " -o wide",
				Verify: "kubectl -n " + ns + " get endpointslices -l kubernetes.io/service-name=" + name + "   # addresses should be listed",
			},
		}
		if matched > 0 {
			f.Evidence[1] = fmt.Sprintf("%d matching pods (%s), none with a ready container", matched, strings.Join(states, ", "))
			f.Hint = "Connections to this service are refused or time out. The pods exist but are not ready: look at their events, readiness probes and logs."
			f.Commands.Check += "; kubectl -n " + ns + " describe pods -l " + selector
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	if len(out) > maxClusterFindings {
		return out[:maxClusterFindings], len(out) - maxClusterFindings
	}
	return out, 0
}

func selects(selector, labels map[string]string) bool {
	for k, v := range selector {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// expandedName reports whether name is an outside name with a cluster search
// suffix appended, as the resolver does when a name has fewer dots than ndots.
// Two dots before the suffix keep "service" and "service.namespace" out.
func expandedName(name, namespace string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	var suffixes []string
	if namespace != "" {
		suffixes = append(suffixes, "."+namespace+".svc.cluster.local")
	}
	suffixes = append(suffixes, ".svc.cluster.local", ".cluster.local")
	for _, s := range suffixes {
		if rest, ok := strings.CutSuffix(name, s); ok {
			return strings.Count(rest, ".") >= 2 && !clusterName(rest)
		}
	}
	return false
}

// clusterName reports whether rest, what is left after removing a search
// suffix, was already an in-cluster name. It may still end in the querying
// pod's namespace, which is unknown when the lookup is unattributed.
func clusterName(rest string) bool {
	inside := func(n string) bool { return strings.HasSuffix(n, ".svc") || strings.HasSuffix(n, ".cluster.local") }
	if inside(rest) {
		return true
	}
	i := strings.LastIndexByte(rest, '.')
	return i > 0 && inside(rest[:i])
}

// dnsFindings reports workloads whose failed lookups are search-suffix
// expansions. The agent's DNS counters are cumulative, so this is what has
// happened since its programs were loaded, not inside the window.
func dnsFindings(stats []models.DNSHealthStat) []Finding {
	type group struct {
		namespace, workload, example string
		failures, worst              uint64
	}
	groups := map[string]*group{}
	for _, d := range stats {
		if d.Failures == 0 || !expandedName(d.Name, d.Namespace) {
			continue
		}
		workload := d.WorkloadName
		if workload == "" {
			workload = d.Pod
		}
		key := d.Namespace + "/" + workload
		g := groups[key]
		if g == nil {
			g = &group{namespace: d.Namespace, workload: workload}
			groups[key] = g
		}
		g.failures += d.Failures
		if d.Failures > g.worst || (d.Failures == g.worst && d.Name < g.example) {
			g.worst, g.example = d.Failures, d.Name
		}
	}
	var keys []string
	for k, g := range groups {
		if g.failures >= dnsExpansionMin {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := groups[keys[i]], groups[keys[j]]
		return a.failures > b.failures || (a.failures == b.failures && keys[i] < keys[j])
	})
	var out []Finding
	for _, k := range keys[:min(len(keys), 10)] {
		g := groups[k]
		subject, check := k, "kubectl get pod -A -o wide   # then: kubectl exec <pod> -- cat /etc/resolv.conf"
		if g.namespace == "" || g.workload == "" {
			subject = "unattributed"
		} else {
			check = "kubectl -n " + quote(g.namespace) + " exec <pod-of-" + g.workload + "> -- cat /etc/resolv.conf"
		}
		out = append(out, Finding{
			ID: "dns-search-expansion", Severity: SeverityWarning, Area: "dns", Subject: subject,
			Title:    "Failed lookups from search-suffix expansion (" + subject + ")",
			Evidence: []string{fmt.Sprintf("%d failed responses since the agent's counters started", g.failures), "for example " + g.example},
			Hint:     "With ndots:5, the Kubernetes default, a name with fewer than five dots is first tried with each search suffix, so each outside lookup costs several failing queries and adds latency. Write outside names with a trailing dot, or lower ndots for this workload.",
			Tradeoff: "With a lower ndots, short in-cluster names of the form service.namespace.svc may need one more query, or their full name.",
			Commands: Commands{Check: check, Fix: "spec:\n  dnsConfig:\n    options:\n    - name: ndots\n      value: \"2\"", Verify: "netractl netdiag   # the failed count stops rising", Undo: "remove the dnsConfig option and roll the workload"},
		})
	}
	return out
}
