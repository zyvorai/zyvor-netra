<div align="center">

<img src="docs/social/netra-hero-dark.jpg" width="840" alt="Zyvor Netra: see every packet's story. Standalone eBPF network observability and emergency network control. A Kerala-style eye with a gold-ringed iris carrying MEKHA in hex, over a Kerala backwater at sunset. Dedicated to Kerala, Thiruvananthapuram." />

# Netra

*Dedicated to Kerala · Thiruvananthapuram · കേരളം · തിരുവനന്തപുരം*

[![CI](https://github.com/zyvorai/zyvor-netra/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-netra/actions/workflows/ci.yml)
[![License: Zyvor Production v2.0](https://img.shields.io/badge/License-Zyvor%20Production%20v2.0-orange.svg)](LICENSE)
[![Version](https://img.shields.io/github/v/release/zyvorai/zyvor-netra?label=version&color=informational)](CHANGELOG.md)
[![Go](https://img.shields.io/badge/Go-netrad%20%C2%B7%20agent%20%C2%B7%20netractl-00ADD8?logo=go&logoColor=white)](go.mod)
[![eBPF](https://img.shields.io/badge/eBPF-cgroup%20%C2%B7%20sockops%20%C2%B7%20TCX%20%C2%B7%20XDP-2997ff)](bpf)
[![Docs](https://img.shields.io/badge/Docs-zyvorai.github.io%2Fzyvor--netra-0071e3)](https://zyvorai.github.io/zyvor-netra/)

[![Book a demo](https://img.shields.io/badge/Book_a_demo-0071e3?style=for-the-badge)](https://zyvor.dev/schedule?utm_source=github&utm_medium=netra&utm_campaign=readme_hero)
[![Paid production pilot](https://img.shields.io/badge/Paid_production_pilot-000000?style=for-the-badge)](mailto:sales@zyvor.dev?subject=Netra%20production%20pilot)
[![Quickstart](https://img.shields.io/badge/Install_with_Helm-63e6be?style=for-the-badge)](#quickstart)

### See every packet's story. Contain the bad ones. Let go automatically.

**[Website](https://zyvorai.github.io/zyvor-netra/)** &nbsp;·&nbsp; **[Mac app: 30-day trial](https://github.com/zyvorai/zyvor-netra/releases/tag/macos-v0.4.2)** &nbsp;·&nbsp; [Quickstart](#quickstart) &nbsp;·&nbsp; [Client overview (PDF)](docs/Netra-Client-Overview.pdf)

**Standalone eBPF network observability and emergency network control for Linux/Kubernetes — with optional Cilium + Hubble enrichment.** Kernel drop attribution, path and congestion diagnostics, live packet capture, and leased deny rules that return to observe on their own, on any CNI.

**Observe-first** · **Lease-bounded, fails open** · **No CNI required** · **No payload collection** · **233 MCP tools**

📖 **[Read the full docs](https://zyvorai.github.io/zyvor-netra/)** — quickstart, architecture, security model, and a product tour.

</div>

<p align="center">
  <a href="#whats-new">What's new</a> ·
  <a href="#what-you-can-do">What you can do</a> ·
  <a href="#a-tour-of-the-console">Tour</a> ·
  <a href="#safe-by-design">Safe by design</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#netra-vs-cilium--hubble">vs Cilium</a> ·
  <a href="#documentation-map">Docs</a> ·
  <a href="#license">License</a>
</p>

---

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/overview-dark.webp">
  <img alt="The Netra Overview page: a live datapath diagram from workloads through kernel hooks and the node agent to the controller, with packet, throughput, DNS and blocked rates underneath." src="docs/ux/console/overview-light.webp">
</picture>

*The Overview page, from a lab deployment with synthetic data.* Every console screenshot below is a light and dark pair and follows your GitHub theme.

> **Which version do the screenshots show?** The console on `main`, including the redesign and Light, Dark or System appearance that is not yet in the published 0.33.0 images. See [Unreleased](CHANGELOG.md#unreleased).

---

## What's new

From [CHANGELOG.md](CHANGELOG.md) (0.28.2 to 0.34.0). Full detail and upgrade notes are there.

**New in 0.34.0:** a redesigned console with a Light, Dark or System appearance menu (System is the default), a new eye mark, readable load errors with Retry, a first-run banner when no node agent is reporting, and phone and accessibility fixes. [Unreleased →](CHANGELOG.md#unreleased)

- **Incident flight recorder** *(0.33.0)*: the last N minutes as one redacted, hash-chained, bounded bundle, with offline `verify`, `diff`, keyed `seal` and an offline post-incident `report`. [Docs →](docs/incident-bundle.md)
- **What changed, then what broke** *(0.33.0)*: one ordered timeline of audit, netlink, BPF attachment, drop, anomaly and alert signals, plus a self-lockout check on deny previews. [Docs →](docs/incident-changes.md)
- **Flow drift, periodic egress and NetworkPolicy coverage** *(0.33.0)*: new and vanished dependencies, steady-interval egress leads, and workloads no NetworkPolicy restricts. [Drift →](docs/flow-drift.md) · [Egress →](docs/egress-beacons.md) · [Coverage →](docs/netpol-coverage.md)
- **Floods, capacity and TLS posture** *(0.33.0)*: per-vector flood findings with a review-only suggested deny, conntrack and ephemeral-port forecasts, and a TLS client inventory. [Docs →](docs/flood-detection.md)
- **Scoped authorization and per-node agent mTLS** *(0.32.0)*: namespace, cluster and tenant ACLs, and agent certificates bound to the reported node. [Authz →](docs/auth-oidc-rbac.md) · [mTLS →](docs/agent-mtls.md)
- **Failed-connection investigation** *(0.32.0)*: a timeline for one failed connection from the API, `netractl` or MCP. [Docs →](docs/investigate-connection.md)
- **Per-second metrics** *(0.30.0)*: host, network, cgroup, process-group, eBPF and workload series every second, with anomaly detection, alerts and exporters. [Docs →](docs/metrics.md)
- **Node isolation, security review, L7 on current kernels** *(0.30.0)*: [Isolation →](docs/node-isolation.md) · [Security review →](docs/security-review.md) · [L7 →](docs/l7-metadata.md)
- **Netlink change recorder and BPF attachment inventory**: which link, address or route changed and who changed it, and a notice when Netra's own hooks have gone. [Netlink →](docs/netlink-recorder.md) · [Attachments →](docs/bpf-attachments.md)
- **macOS app** *(separate version 0.4.2)*: a notarized native client for a controller. See [Mac app](#mac-app).

---

## What you can do

| When this happens… | Netra gives you… |
|---|---|
| Traffic disappears and nobody can say where | Kernel drop attribution: the connection, the reason, and the kernel function that dropped it |
| You need to act now, but enforcement is scary | Leased deny that reverts by itself, previewed against live traffic first |
| Your CNI is not Cilium, or you cannot change it | cgroup v2 hooks that work on any CNI, with no kernel module and no app changes |
| "The network is slow" with no evidence | TCP path diagnostics and a Congestion Map that colors every layer of the Linux network stack by its worst finding |
| A chart spiked and you need to know why | Per-second metrics with anomaly detection, where every spike links to the flows, drop reasons and captures from that window |
| You need packets from one node, now | Filtered, time-bounded live capture with a Wireshark-style layered decode, one click from a finding |
| Your AI agent should investigate without breaking things | An MCP server with 233 tools; mutations stay behind `NETRA_MCP_ALLOW_MUTATIONS` |

Netra does not require Cilium. The node agent owns its own programs and maps below `/sys/fs/bpf/netra`. If Cilium/Hubble exists, Netra can manage `CiliumNetworkPolicy` and display Hubble flows, but both integrations are opt-in.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/readme-capabilities.jpg">
  <img alt="Capabilities at a glance: Observe, Diagnose, Contain, Integrate" src="docs/ux/readme-capabilities-light.jpg">
</picture>

---

## A tour of the console

Four jobs, in the order you usually need them: **observe** what is happening, **diagnose** why, **monitor** it over time, **contain** it safely.

### Observe

Flows with pod and owner attribution, TCP health, DNS, TLS SNI and HTTP Host metadata, behavior baselines and drift. Live Hubble flows when Cilium is present. [Capabilities →](docs/capabilities.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/connections-dark.webp">
  <img alt="The Investigate page listing sampled connections: blocked and passed outcomes, the pod and node each came from, source and destination, hook, and an Explain connection button on every row." src="docs/ux/console/connections-light.webp">
</picture>

*Native connections: every sampled event with its workload, node and hook, and an **Explain connection** button.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/history-dark.webp">
  <img alt="Flows: filters for time window, namespace, pod, peer, protocol and app, above a flow history table showing workload, peer, protocol, process, packets and blocked counts." src="docs/ux/console/history-light.webp">
</picture>

*Flow history without Hubble: who talked to whom, by which process, how many packets and how many were blocked.*

### Diagnose

**TCP path diagnostics** measure connect latency and transport pressure per workload, plus edge-observed handshake and RTT histograms that see NAT'd flows. [Path →](docs/path-diagnostics.md) · [Edge intel →](docs/edge-tcp-intel.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/path-dark.webp">
  <img alt="TCP path diagnostics: transport pressure and connect latency per workload, with edge TCP intelligence." src="docs/ux/console/path-light.webp">
</picture>

**Congestion Map** colors every layer of the Linux network stack by its worst finding, cluster-wide. One click jumps to a capture on the offending node. [Kernel diagnostics →](docs/kernel-network-diagnostics.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/congestion-dark.webp">
  <img alt="The Congestion Map: ingress and egress paths through the Linux network stack, each stage colored healthy, warning or critical, with a critical TCP accept queue and a warning on softirq backlog." src="docs/ux/console/congestion-light.webp">
</picture>

**Drop Explain** answers "why was this dropped?" with kernel reasons and policy context. [Drop diagnostics →](docs/drop-diagnostics.md) · [Drop info →](docs/drop-info.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/drops-dark.webp">
  <img alt="Drop Diagnostics: a headline count of dropped packets, counters for kernel, softnet, policy, interface and qdisc drops, and attributed drops by reason such as NETFILTER_DROP and TCP_LISTEN_OVERFLOW." src="docs/ux/console/drops-light.webp">
</picture>

**Packet Capture** streams a filtered, time-bounded capture live, color-coded by protocol, with pod and VM attribution, a Wireshark-style layered decode and hex dump. Opt-in auto-capture persists PCAPs on critical findings. [Capture →](docs/capture.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/capture-dark.webp">
  <img alt="Capture live view: a color-coded terminal feed of packets with source and destination pod names, protocol and length." src="docs/ux/console/capture-light.webp">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/decode-dark.webp">
  <img alt="A live-view row expanded into a Wireshark-style decode: workload attribution, then Frame, Ethernet and IP layers with their fields." src="docs/ux/console/decode-light.webp">
</picture>

*From a Congestion Map finding to a decoded live capture on the offending node, in about twenty seconds (recorded against synthetic data).*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/congestion-to-capture-dark.gif">
  <img alt="A recording of the console: a critical TCP accept queue finding on the Congestion Map, the stage detail, Capture on edge-02, a live packet feed, and one packet expanded into its layers." src="docs/ux/console/congestion-to-capture-light.gif">
</picture>

More: [DNS, ICMP, behavior and rate insights](docs/diagnostics-overview.md).

### Monitor

**Per-second metrics, zero config.** Every node streams host, network stack, conntrack, cgroup, process-group, eBPF datapath and per-workload RED series to the controller, kept at 1 s for an hour, 1 min for two weeks and 1 h for a year. The **Metrics** page charts every context live, with an anomaly ribbon on each chart. [Metrics →](docs/metrics.md)

- **Anomaly detection** on every dimension (unsupervised k-means, stdlib Go), plus "what changed here" ranking for any time range you drag across. [Anomalies →](docs/anomaly-detection.md)
- **Metric alerts** with Netdata-style rules and hysteresis, over 40 built in (CPU, memory, disk, interfaces, TCP, conntrack, workload RED, eBPF drops), sent through your existing Slack, webhook or PagerDuty channels. [Alerts →](docs/metric-alerts.md)
- **Evidence behind every chart**: a spike links straight to the flows, drop reasons, TCP/DNS/HTTP boards and captures from the same window. Metrics and packets in one place.
- **App collectors** for nginx, Apache, HAProxy, Redis, memcached, Envoy, CoreDNS, etcd and any Prometheus endpoint, with optional discovery. [Apps →](docs/app-collectors.md)
- **Export** to Prometheus remote write, OTLP or Graphite, and a read-only fleet roll-up across clusters.

Collectors are read-only, process groups use the kernel comm only (never argv or environment), and alerts never touch enforcement.

### Contain

Deny by IP, CIDR, port, DNS name, TLS SNI, UID or process, scoped to a namespace, pod, owner or label. Preview the blast radius first. Policy apply stays plan-token + risk confirm. [Firewall page →](docs/firewall.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/firewall-dark.webp">
  <img alt="The Firewall page: mode enforce with 14 minutes of lease left, and a table of rules (CIDR, DNS, NetPol v2, port, rate) each with edit, history and delete." src="docs/ux/console/firewall-light.webp">
</picture>

*Enforce is always under a lease: the header shows the lease time left, and every rule keeps its edit history with an undo.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/policies-dark.webp">
  <img alt="The Policies page: a Cilium workbench with GitOps drift status, a default-deny warning, and Preflight, Simulate against observed traffic, Server dry-run and Apply CRD actions." src="docs/ux/console/policies-light.webp">
</picture>

**Preflight** compares the live policy, runs a Kubernetes dry-run and issues a five-minute one-shot receipt bound to the exact candidate. **Simulate** replays the candidate against observed traffic and shows what would be allowed, denied or unverified.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/preview-dark.webp">
  <img alt="Preflight result for a policy: a MEDIUM risk rating, a default-deny warning, GitOps reconciler status, and simulation rows marking observed connections as allowed, denied or unverified." src="docs/ux/console/preview-light.webp">
</picture>

With Cilium enabled, **Pods** and **VMs** get one-click lock down / unlock through the same plan → receipt → apply path:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/lockdown-dark.webp">
  <img alt="The Pods page: an inventory across namespaces with one pod selected and its Entity panel showing Lock down, Unlock and Preflight." src="docs/ux/console/lockdown-light.webp">
</picture>

---

## Safe by design

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/readme-lease-safety.jpg">
  <img alt="Lease-bounded enforcement: observe, leased enforce, automatic return to observe" src="docs/ux/readme-lease-safety-light.jpg">
</picture>

| Promise | What it means |
|---|---|
| Observe-first | Rules can be staged while observing. Nothing is dropped until you enforce |
| Leased enforcement | Returns to **observe** when the lease expires, the agent cannot refresh controller state, the controller restarts, or HA leadership changes |
| No payloads | No application payloads, no argv/cmdline, no Secret contents. Opt-in sampled sensors keep counts only |
| Gated automation | MCP mutations stay behind `NETRA_MCP_ALLOW_MUTATIONS`; AI endpoints are read-only |
| Cilium-safe | Never modifies or pins over Cilium-owned BPF maps |

Details: [Architecture and visibility boundaries](docs/architecture.md) · [Safety and persistence](docs/install.md#safety-and-persistence).

---

## How it fits together

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/readme-how-it-works.jpg">
  <img alt="How Netra works: kernel hooks, pinned maps, node agent, controller, and you" src="docs/ux/readme-how-it-works-light.jpg">
</picture>

```text
                        Browser / netractl
                               |
                               v
                    +---------------------+
                    |      netrad        |
                    | API + UI + state    |
                    +----------+----------+
                               |
                 desired config| node reports
                               v
       +------------------------------------------------+
       |          netra-agent on every Linux node      |
       |                                                |
       | cgroup skb + socket hooks       optional TCX   |
       |          |                         optional XDP |
       |          +------ Netra maps/ring buffer ------+
       |                 /sys/fs/bpf/netra             |
       +------------------------------------------------+
```

`netrad` serves HTTPS on `:30870` by default. Hook model, visibility boundaries and the optional Cilium/Hubble integration: [docs/architecture.md](docs/architecture.md) · [Standalone eBPF](docs/standalone-ebpf.md).

---

## Quickstart

**Install the dependencies in one step** (Debian or Ubuntu; uses `sudo`):

```bash
git clone https://github.com/zyvorai/zyvor-netra.git && cd zyvor-netra
./scripts/install-deps.sh
```

It installs git, openssl, `make`, clang/LLVM with the kernel headers, Go, Helm and kubectl; tools that are already new enough are left alone, and downloads are checked against their published SHA-256. It does not create a Kubernetes cluster. Installing more than one Zyvor product? See [Install the whole stack](https://github.com/zyvorai/zyvor-kairon/blob/main/docs/guides/install-the-stack.md).

You need a Kubernetes cluster, `helm` and a kubeconfig (on a k3s server: `export KUBECONFIG=/etc/rancher/k3s/k3s.yaml`,
run as root). From a checkout of this repository, Helm alone installs the published images:

```bash
helm upgrade --install netra ./helm/netra --namespace netra-system --create-namespace \
  --set auth.apiKey="$(openssl rand -hex 32)" --set auth.agentKey="$(openssl rand -hex 32)"
kubectl -n netra-system port-forward svc/netra 30870:30870   # then https://127.0.0.1:30870
```

Sign in as `admin`. The password is the random API key of this install; read it with:

```bash
kubectl -n netra-system get secret netra-auth -o jsonpath='{.data.api-key}' | base64 -d; echo
```

On a chart from this checkout you can leave both `--set auth.*` flags out: the chart then generates the keys itself and keeps them on upgrade.

The service is `ClusterIP` by default; add `--set service.type=NodePort --set service.nodePort=30870` (or
`netractl install --node-port 30870`) to open it on `<node-ip>:30870`.

To use the `netractl` CLI, build it first (needs `make` and Go 1.27; no release binaries are published):

```bash
make install                              # netractl → /usr/local/bin (or PREFIX=$HOME/.local)
# With the Helm install above and its port-forward running (netractl defaults to https://127.0.0.1:30870):
export NETRA_API_KEY="$(kubectl -n netra-system get secret netra-auth -o jsonpath='{.data.api-key}' | base64 -d)"
netractl status
```

`netractl install --namespace netra-system`, run from the checkout (it uses `./helm/netra`; `helm` must be on
`PATH`), is an alternative to the `helm` command above: it installs the controller and the node agent DaemonSet,
generates new API and agent keys and prints the API key.

### Dashboard login (testers)

Open `https://<node-ip>:30870` (accept the self-signed TLS warning). There is **no default password** — do not try `Admin@321`.

| Field | What to enter |
|---|---|
| **Username** | `admin` (fixed; cosmetic) |
| **Password** | the controller API key — paste the whole key |

**Where the key is:**

```bash
# After scripts/deploy-remote.sh, on the controller host:
cat ~/.netra/api-key
# or:
grep NETRA_API_KEY ~/.netra/env

# Helm secret (cluster):
kubectl -n netra-system get secret netra-auth -o jsonpath='{.data.api-key}' | base64 -d; echo
```

The sign-in page shows these commands under **Don't have the key?**. `scripts/deploy-remote.sh` mints a random key unless you set `NETRA_API_KEY` yourself, and writes it to `~/.netra/api-key` (mode 600) and `~/.netra/env`. Full detail: [Signing in](docs/dashboard-login.md).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/login-dark.webp">
  <img alt="The Netra sign-in page: username and password fields, with the password being the controller API key, and a collapsed "Don't have the key?" help." src="docs/ux/console/login-light.webp">
</picture>

Requires Linux with cgroup v2 and bpffs; practical baseline Linux 5.8+ (TCX 6.6+). Run [`netra-doctor`](docs/host-readiness.md) on a node first (`go build ./cmd/netra-doctor && sudo ./netra-doctor`). Full steps, Helm values, Cilium/Hubble and CLI examples: **[Install guide](docs/install.md)**.

---

## Netra vs Cilium + Hubble

![Netra vs Cilium + Hubble: eBPF visibility and a kill switch, keep your CNI](docs/ux/readme-vs.jpg)

| | **Netra** | **Cilium + Hubble** |
|---|---|---|
| What it is | Observability and emergency control that runs next to your CNI | A CNI with Hubble observability built on its datapath |
| Adoption | Helm install of a controller and a node agent DaemonSet; no CNI change | Cilium becomes the cluster's CNI |
| Kernel hooks | cgroup skb, connect/sendmsg, sockops; optional `kfree_skb`, TCX and XDP | Cilium's own eBPF datapath |
| Enforcement model | Leased deny that returns to observe when the lease expires or the controller loses state | Network policies persist until removed |
| Drop diagnosis | Kernel drop reason and dropping function per connection, plus Drop Explain | Hubble flow verdicts and drop reasons from the Cilium datapath |
| Plain Linux hosts | The same agent and hooks | Built around Cilium-managed networking |
| Works together | Optional `CiliumNetworkPolicy` authoring and Hubble Relay flows | — |
| **Choose Cilium + Hubble when** | | You want a full CNI with policy enforcement and Hubble observability built in, and can make it your CNI |

Netra never modifies or pins over Cilium-owned BPF maps, so the two can share a cluster.

---

## Mac app

A native Mac client for a running Netra controller, for operators who want the dashboard as an app. It is a client of the controller API: it ships no agent and needs a controller to connect to.

**Two version numbers.** The Netra server (controller, agent, `netractl`, Helm chart, images) is at **0.34.0** (release `v0.34.0`). The Mac app has its own version, **0.4.2** (release `macos-v0.4.2`). They are released separately; 0.4.2 is the Mac app's current version, not an older server.

| | |
|---|---|
| **Get it** | [Netra 0.4.2](https://github.com/zyvorai/zyvor-netra/releases/tag/macos-v0.4.2): `Netra-0.4.2.dmg` (SHA-256 `edc59dd8909666673d71dd0c709e9c6cd8798e66ee341d3ee697f84b9c1d79c7`, also in the release notes and in `Netra-0.4.2.dmg.sha256`) |
| **Trial key** | The app runs without a key. For a 30-day trial key, email **sales@zyvor.dev**. The app checks the signed key (`ZYV1.`) offline. The 30-day trial applies to the paid production licence and support; no data is lost when it ends. |
| **Requirements** | macOS 15 or later, Apple silicon or Intel |
| **Notarized** | Developer ID signed and notarized by Apple |

Production use follows the same terms as the rest of Netra (see [License](#license)). The Mac app's source code is private.

## For AI agents and operators

- **`netractl`** — the operator CLI. [Docs →](docs/netractl.md)
- **Security review** — DNS QTYPE, versioned threat feeds with TTL/rollback and optional HTTPS refresh, flat deny-predicate suggestions, and exact-workload security correlation. [Docs →](docs/security-review.md)
- **MCP server** — 233 stdio tools (171 read, 62 opt-in mutating) for AI agents. [Docs →](docs/mcp-integration.md)
  - MCP Registry: [`io.github.zyvorai/netra`](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.zyvorai%2Fnetra/versions/latest) (live since v0.30.1), image `ghcr.io/zyvorai/netra-mcp:0.33.0`. [Install and use →](docs/mcp-integration.md#use-it)
- **Built-in AI briefs** — heuristic by default, optional OpenAI-compatible rewrite, read-only. [Docs →](docs/ai.md)
- **Export** — SIEM (CEF, syslog, JSONL, OTLP), Prometheus (scrape and remote write), Grafana, Loki, Graphite, Slack and Teams ChatOps.

## Netra or PacketWolf?

Netra and **PacketWolf** cover the same eBPF territory from opposite directions. They are **counterparts, not a wired pipeline**.

| Choose **Netra** when… | Choose **PacketWolf** when… |
| --- | --- |
| CNI-independent observe + leased emergency kill-switch | Cilium is already the CNI of record |
| Path/Drop/Congestion diagnostics without a full platform | Full AutoPolicy / healer / operator stack |

Rules: [docs/packetwolf.md](docs/packetwolf.md) · [Suite placement](https://zyvorai.github.io/zyvor-netra/docs/core-concepts/packetwolf).

## Documentation map

| I want to… | Read |
|---|---|
| See everything Netra observes and controls | [Capabilities](docs/capabilities.md) · [Feature catalog](docs/p0-p5-surfaces.md) |
| Understand diagnostics | [Diagnostics overview](docs/diagnostics-overview.md) |
| Monitor nodes and workloads per second | [Metrics](docs/metrics.md) · [Metric alerts](docs/metric-alerts.md) · [Anomaly detection](docs/anomaly-detection.md) · [App collectors](docs/app-collectors.md) |
| Understand the hooks and architecture | [Architecture](docs/architecture.md) · [Standalone eBPF](docs/standalone-ebpf.md) |
| Install and configure | [Install guide](docs/install.md) · [Helm/manifests](deploy/README.md) · [Host readiness](docs/host-readiness.md) · [systemd, Docker, Podman](docs/run-modes.md) · [Operate it](docs/operations.md) |
| Operate it | [netractl](docs/netractl.md) · [High availability](docs/high-availability.md) |
| Browse the code | [Repository layout](docs/repository-layout.md) · [CI](docs/ci.md) |
| Evaluate it as a buyer | [Buyers guide](docs/sales/buyers-guide.md) · [Brochure and PDFs](docs/sales) · [Resources](https://zyvorai.github.io/zyvor-netra/resources) |

---

## Maturity

Netra's latest release is **0.34.0** ([CHANGELOG.md](CHANGELOG.md)). Shipped observe and leased-control surfaces are **GA**. The table below says what runs by default versus what stays opt-in for privacy or safety ([architecture](docs/architecture.md)):

| Area | Status |
|---|---|
| cgroup skb ingress/egress, connect/sendmsg, sockops hooks | GA (default) |
| `kfree_skb` drop reasons, TCX, XDP | GA (optional attach), on selected interfaces |
| Enforcement | GA — observe by default; leased enforce returns to observe |
| TLS SNI, HTTP Host, DNS names and query types | GA (default, `NETRA_L7=auto`), Linux 5.17+; dropped on older kernels |
| TLS fingerprints (JA3/JA4) | GA (default, `agent.tlsfp: auto`) |
| DNS anomaly detect / scan detect | GA (default); observe-only |
| Per-second metrics, anomalies, metric alerts | GA (default, `NETRA_METRICS_ENABLED`); alerts only notify |
| Auto-capture on critical drops | GA (default); bounded duration/cooldown/PPS; disable with `alerting.autoCapture.enabled=false` |
| Auto-mitigate (volumetric) | GA (default); acts only under an active enforce lease; fails open |
| Node isolation | GA — loaded (`agent.nodeIsolation: auto`), inert until a per-node policy is set; shadow or enforce (leased) |
| Security review, threat-feed history and rollback | GA (read-only); HTTPS feed refresh only when `NETRA_INTEL_SOURCE_URL` is set |
| Flow-history reports (drift, volume shift, periodic egress) and NetworkPolicy coverage | GA (read-only); coverage needs `get`/`list` on NetworkPolicies |
| Historical deny preview (flow history) | GA — live counters plus optional `--since` / flowlog window |
| Sampled L7 and TLS plaintext sensors | Opt-in (privacy), off by default |
| Cilium `CiliumNetworkPolicy` and Hubble integration | Opt-in (`cilium.enabled`, `hubble.enabled`) |
| MCP mutating tools | Opt-in (safety, `NETRA_MCP_ALLOW_MUTATIONS`) |

---

## Part of the Zyvor stack

| Product | Role next to Netra |
|---|---|
| **Netra** | Standalone eBPF network observability and leased emergency control, on any CNI |
| **[Paqtra](https://github.com/zyvorai/zyvor-paqtra)** | Next to Netra on Cilium clusters: Hubble flow tracing, drop explanations and policy preview |
| **[Rivora](https://github.com/zyvorai/zyvor-rivora)** | Next to Netra: CNI-independent eBPF L4 load balancer with XDP, Maglev and BGP |
| **[Zorvia](https://github.com/zyvorai/zyvor-zorvia)** | Next to Netra: KubeVirt VM platform; with Cilium enabled, Netra's VMs page shows KubeVirt VMs with live flows and lock down |
| **[netevd](https://github.com/zyvorai/zyvor-netevd)** | Next to Netra on hosts: netlink and eBPF network events into hook scripts and policy routing |

→ [zyvor.dev](https://zyvor.dev)

---

## License

Netra is source-available under the **[Zyvor Production Licence v2.0](LICENSE)** (SPDX `LicenseRef-Zyvor-Production-2.0`, also in [LICENSES/](LICENSES/LicenseRef-Zyvor-Production-2.0.txt)).

- **Free, with no order** ([Netra Free Use Addendum](NETRA-FREE-USE-ADDENDUM.md)): evaluate on any number of nodes for 60 days (no production use), or run up to 3 nodes, production included.
- Beyond that, a paid Order under the Zyvor Production Licence v2.0 is needed, and **production use of Netra** above 3 nodes requires an annual enterprise subscription. Plans, support levels and terms: [docs/SUBSCRIPTION-MODEL.md](docs/SUBSCRIPTION-MODEL.md) · [Enterprise pricing](docs/sales/enterprise-pricing.md) · [Pricing](https://zyvor.dev/pricing?utm_source=github&utm_medium=netra&utm_campaign=readme_license) · [sales@zyvor.dev](mailto:sales@zyvor.dev).

**Pricing (annual, production use).**

| Edition | Capacity | USD per year (worldwide, excl. tax) | India (INR per year, incl. 18% GST) |
|---|---|---|---|
| Essentials | 50 nodes · 3 clusters · 1 site | USD 15,000 | INR 1,486,800 |
| Enterprise | 200 nodes · 10 clusters · 3 sites | USD 36,000 | INR 3,568,320 |
| Scale | 1,000 nodes · 25 clusters · 10 sites | USD 72,000 | INR 7,136,640 |
| Single node | 1 node | USD 257 per node per year | INR 25,499 per node per year |

Founding offer: USD 29,000 (INR 2,874,480 in India) for the first three reference customers, with two-year price protection. Paid production pilot: USD 6,000 to 12,000 (INR 594,720 to 1,189,440 in India) for 90 days, credited to year one. A 30-day trial key is available for the Mac app and production evaluation. Prices: INR incl. 18% GST in India; US dollars excl. tax elsewhere (VAT, GST or sales tax added where applicable). Pay online by UPI, card or netbanking where a buy page exists; international cards work (charged in rupees). Orders of USD 5,000 or more and quotes are invoiced in USD through Skydo. Custom pricing: contact [sales@zyvor.dev](mailto:sales@zyvor.dev). Buy or get a quote: [zyvor.dev/buy](https://zyvor.dev/buy#netra).

Contributions: [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately per [SECURITY.md](SECURITY.md).

---

<div align="center">

### See it, contain it, let go automatically

[![Book a demo](https://img.shields.io/badge/Book_a_demo-0071e3?style=for-the-badge)](https://zyvor.dev/schedule?utm_source=github&utm_medium=netra&utm_campaign=readme_footer)
[![Paid production pilot](https://img.shields.io/badge/Start_a_paid_production_pilot-000000?style=for-the-badge)](mailto:sales@zyvor.dev?subject=Netra%20production%20pilot)
[![Pricing](https://img.shields.io/badge/Pricing-1d1d1f?style=for-the-badge)](https://zyvor.dev/pricing?utm_source=github&utm_medium=netra&utm_campaign=readme_footer)
[![Contact sales](https://img.shields.io/badge/Contact_sales-63e6be?style=for-the-badge)](mailto:sales@zyvor.dev?subject=Netra)
[![Star on GitHub](https://img.shields.io/github/stars/zyvorai/zyvor-netra?style=for-the-badge&logo=github&label=Star&color=2997ff)](https://github.com/zyvorai/zyvor-netra)

</div>