<div align="center">

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/social/netra-hero-dark.jpg">
  <img src="docs/social/netra-hero.gif" width="100%" alt="Netra: eBPF network observability and leased emergency network control for Linux and Kubernetes, on any CNI. Dedicated to Kerala, Thiruvananthapuram.">
</picture>

[![CI](https://github.com/zyvorai/zyvor-netra/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-netra/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zyvorai/zyvor-netra?label=release&color=0071e3)](https://github.com/zyvorai/zyvor-netra/releases)
[![License: Zyvor Production Licence v2.0](https://img.shields.io/badge/license-Zyvor_Production_Licence_v2.0-0071e3)](LICENSE)

[Quickstart](#quickstart) &nbsp;·&nbsp; [Documentation](https://zyvorai.github.io/zyvor-netra/) &nbsp;·&nbsp; [Console tour](docs/console-tour.md) &nbsp;·&nbsp; [Mac app](docs/mac-app.md)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/overview-dark.webp">
  <img alt="The Netra Overview page: a live datapath diagram from workloads through kernel hooks and the node agent to the controller, with packet, throughput, DNS and blocked rates underneath." src="docs/ux/console/overview-light.webp">
</picture>

<div align="center"><sub>The Overview page, from a lab deployment with synthetic data.</sub></div>

## Quickstart

You need a Kubernetes cluster with Linux nodes (cgroup v2 and bpffs, kernel 5.8 or newer), `helm` and a kubeconfig.

The agent needs bpffs mounted at `/sys/fs/bpf` on every node. A node booted with systemd normally has it already; a [kind](https://kind.sigs.k8s.io/) node may not, and there `netra-agent` crash-loops with `mkdir /sys/fs/bpf/netra: no such file or directory`. On kind, mount it if it is missing, before installing and again after a node restarts:

```sh
for node in $(kind get nodes); do docker exec "$node" sh -c 'mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf'; done
```

```bash
git clone https://github.com/zyvorai/zyvor-netra.git && cd zyvor-netra
helm upgrade --install netra ./helm/netra --namespace netra-system --create-namespace \
  --set auth.apiKey="$(openssl rand -hex 32)" --set auth.agentKey="$(openssl rand -hex 32)"
kubectl -n netra-system rollout status deploy/netra --timeout=5m
kubectl -n netra-system port-forward svc/netra 30870:30870
```

Open <https://127.0.0.1:30870> and accept the self-signed certificate. Sign in as `admin`; the password is this install's API key:

```bash
kubectl -n netra-system get secret netra-auth -o jsonpath='{.data.api-key}' | base64 -d; echo
```

Netra starts in **observe** mode. Note that [auto-capture](docs/capture.md) is on by default and can save packets, including cleartext, when it sees critical drops; add `--set alerting.autoCapture.enabled=false` to turn it off.

More: [Install guide](docs/install.md) (dependencies, `netractl`, NodePort, Cilium) · [Run without Kubernetes](docs/run-modes.md) · [Host readiness](docs/host-readiness.md) · [Signing in](docs/dashboard-login.md)

## What you get

| Feature | What it does |
|---|---|
| **Drop attribution** | Which connection was dropped, the kernel's reason and the function that dropped it. [Drop diagnostics](docs/drop-diagnostics.md) |
| **Path and congestion diagnostics** | TCP connect latency and transport pressure per workload, and a map of the Linux network stack coloured by its worst finding. [Path](docs/path-diagnostics.md) · [Kernel](docs/kernel-network-diagnostics.md) |
| **Live packet capture** | Filtered, time-bounded capture from a node, with a layered decode. [Capture](docs/capture.md) |
| **Per-second metrics** | Host, network, cgroup, eBPF and workload series, with anomaly detection and alerts. [Metrics](docs/metrics.md) |
| **Leased deny** | Preview a deny against observed traffic, then enforce it under a lease that returns to observe. [Firewall](docs/firewall.md) · [Safety](docs/safety.md) |
| **For automation** | `netractl`, and an MCP server whose changes are off unless you set `NETRA_MCP_ALLOW_MUTATIONS`. [netractl](docs/netractl.md) · [MCP](docs/mcp-integration.md) |

Cilium is not required. If you run Cilium and Hubble, their integration is [opt-in](docs/install.md#optional-cilium--hubble).

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/ux/readme-how-it-works.jpg">
  <img alt="How Netra works: kernel hooks, pinned maps, node agent, controller, and you" src="docs/ux/readme-how-it-works-light.jpg">
</picture>

A node agent loads Netra's own eBPF programs and maps under `/sys/fs/bpf/netra`; the `netrad` controller serves the API and web console. [Architecture and visibility boundaries](docs/architecture.md)

## Documentation

| Topic | Pages |
|---|---|
| Features | [Capabilities](docs/capabilities.md) · [Diagnostics](docs/diagnostics-overview.md) · [Console tour](docs/console-tour.md) |
| Operate | [Operations](docs/operations.md) · [High availability](docs/high-availability.md) · [Helm and manifests](deploy/README.md) |
| Decide | [Maturity](docs/maturity.md) · [Netra, Cilium and PacketWolf](docs/comparisons.md) · [Buyers guide](docs/sales/buyers-guide.md) |
| Project | [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) |

## Licence

**Free** on up to 3 nodes for your own use, production included.\
**Free to evaluate** for 60 days on any number of nodes (not for production).\
**Anything else** needs a paid order: [pricing](https://zyvor.dev/pricing) · sales@zyvor.dev

Source-available under the [Zyvor Production Licence v2.0](LICENSE) with the
[Free Use Addendum](NETRA-FREE-USE-ADDENDUM.md). Those files are the terms; this is a summary.
Earlier releases keep the licence they shipped with.

A 30-day trial key is available from sales@zyvor.dev.

Contributions: [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
