<div align="center">

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/social/netra-hero-dark.jpg">
  <img src="docs/social/netra-hero.gif" width="100%" alt="Netra: eBPF network observability and leased emergency network control for Linux and Kubernetes, on any CNI. Dedicated to Kerala, Thiruvananthapuram.">
</picture>

### See why the network is failing, down to the kernel reason. Block traffic on a lease that lets go by itself.

[![CI](https://github.com/zyvorai/zyvor-netra/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-netra/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zyvorai/zyvor-netra?label=release&color=0071e3)](https://github.com/zyvorai/zyvor-netra/releases)
[![License: Zyvor Production Licence v2.0](https://img.shields.io/badge/license-Zyvor_Production_Licence_v2.0-0071e3)](LICENSE)

[Quickstart](#quickstart) &nbsp;·&nbsp; <a href="#see-it">Screenshots</a> &nbsp;·&nbsp; <a href="#how-it-works">Architecture</a> &nbsp;·&nbsp; [Documentation](https://zyvorai.github.io/zyvor-netra/) &nbsp;·&nbsp; [Console tour](docs/console-tour.md) &nbsp;·&nbsp; [Mac app](docs/mac-app.md)

</div>

Netra is eBPF network observability and leased emergency network control for Linux and Kubernetes. It loads its own programs, so it works on any CNI; [Cilium and Hubble are optional](docs/install.md#optional-cilium--hubble).

> **Mac App Store:** *Netra Network Console* has been submitted to Apple and is awaiting review, so it is not available there yet. The store edition has its own [privacy policy](https://zyvorai.github.io/zyvor-netra/privacy-mac.html).
>
> **Coming in the next version** of the Mac app (not released; not in the version awaiting review): pinned pages, open alerts in the menu bar, alert filters and search, copy from tables and alerts, a warning when the controller stops answering, and optional notifications. [Details](docs/mac-app.md#coming-in-the-next-version).

## From clone to console

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/social/netra-quickstart-still.png">
  <img src="docs/social/netra-quickstart.gif" width="100%" alt="Terminal recording: clone the repository, install the Helm chart into netra-system, wait for the netra deployment to roll out, and port-forward the console to 127.0.0.1:30870.">
</picture>

<sub>Output copied from the CI job that runs the <a href="#quickstart">Quickstart</a> on a kind cluster.</sub>

## What you get

<table>
<tr>
<td width="33%" valign="top">🎯 <b>Drop attribution</b><br>Which connection was dropped, the kernel's reason and the function that dropped it. <a href="docs/drop-diagnostics.md">Drops</a></td>
<td width="33%" valign="top">🛣️ <b>Path diagnostics</b><br>TCP connect latency and transport pressure per workload. <a href="docs/path-diagnostics.md">Path</a></td>
<td width="33%" valign="top">🧩 <b>Kernel map</b><br>The Linux network stack, coloured by its worst finding. <a href="docs/kernel-network-diagnostics.md">Kernel</a></td>
</tr>
<tr>
<td width="33%" valign="top">🔬 <b>Live capture</b><br>Filtered, time-bounded capture from a node, with a layered decode. <a href="docs/capture.md">Capture</a></td>
<td width="33%" valign="top">📈 <b>Per-second metrics</b><br>Host, network, cgroup, eBPF and workload series, anomalies and alerts. <a href="docs/metrics.md">Metrics</a></td>
<td width="33%" valign="top">🔐 <b>Leased deny</b><br>Preview against observed traffic, then enforce under a lease that returns to observe. <a href="docs/firewall.md">Firewall</a> · <a href="docs/safety.md">Safety</a></td>
</tr>
<tr>
<td width="33%" valign="top">⌨️ <b><code>netractl</code></b><br>The same data and controls from a terminal. <a href="docs/netractl.md">netractl</a></td>
<td width="33%" valign="top">🤖 <b>MCP server</b><br>Changes are off unless you set <code>NETRA_MCP_ALLOW_MUTATIONS</code>. <a href="docs/mcp-integration.md">MCP</a></td>
<td width="33%" valign="top">🧱 <b>Any CNI</b><br>cgroup and socket hooks by default; TCX and XDP on chosen interfaces. <a href="docs/architecture.md">Hooks</a></td>
</tr>
</table>

<a id="see-it"></a>

## See it

The web console, from a lab deployment with synthetic data.

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/overview-dark.webp"><img src="docs/ux/console/overview-light.webp" alt="The Netra Overview page: a live datapath diagram from workloads through kernel hooks and the node agent to the controller, with packet, throughput, DNS and blocked rates underneath."></picture>

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/congestion-to-capture-dark.gif"><img src="docs/ux/console/congestion-to-capture-light.gif" width="100%" alt="Recording of the console going from the congestion view to a packet capture."></picture>

| Drops | Firewall |
|:---:|:---:|
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/drops-dark.webp"><img src="docs/ux/console/drops-light.webp" alt="The drops page of the console."></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/firewall-dark.webp"><img src="docs/ux/console/firewall-light.webp" alt="The firewall page of the console."></picture> |
| **Packet decode** | **Policy preflight** |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/decode-dark.webp"><img src="docs/ux/console/decode-light.webp" alt="A captured packet decoded layer by layer."></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/ux/console/preview-dark.webp"><img src="docs/ux/console/preview-light.webp" alt="Preflight result for a policy, with a simulation against observed traffic."></picture> |

## How it works

```mermaid
flowchart LR
    U["Browser · netractl · netra-mcp"] -->|HTTPS :30870| C["netrad<br/>API · console · desired state"]
    C -.->|optional| O["Cilium NetworkPolicy<br/>Hubble Relay"]
    subgraph N["every Linux node"]
        A["netra-agent"]
        H["eBPF hooks<br/>cgroup skb · connect/sendmsg · sockops<br/>optional: TCX · XDP"]
        M[("maps and ring buffer<br/>/sys/fs/bpf/netra")]
        A -->|loads| H
        H --> M
        M <--> A
    end
    C -->|desired config| A
    A -->|node reports| C
```

A node agent loads Netra's own eBPF programs and maps; the `netrad` controller serves the API and web console. [Architecture and visibility boundaries](docs/architecture.md)

## Quickstart

You need a Kubernetes cluster with Linux nodes (cgroup v2 and bpffs, kernel 5.8 or newer), `git`, `kubectl`, [Helm](https://helm.sh/docs/intro/install/) 3.14 or newer and a kubeconfig.

No Helm yet:

```sh
curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash
```

On K3s the kubeconfig is readable by root only, and Helm does not find it by itself. On the server:

```sh
mkdir -p ~/.kube && sudo cat /etc/rancher/k3s/k3s.yaml > ~/.kube/k3s.yaml && chmod 600 ~/.kube/k3s.yaml
export KUBECONFIG=~/.kube/k3s.yaml
```

The agent needs bpffs mounted at `/sys/fs/bpf` on every node. A node booted with systemd normally has it already; a [kind](https://kind.sigs.k8s.io/) node may not, and there `netra-agent` crash-loops with `mkdir /sys/fs/bpf/netra: no such file or directory`. On kind, mount it if it is missing, before installing and again after a node restarts:

```sh
for node in $(kind get nodes); do docker exec "$node" sh -c 'mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf'; done
```

```bash
git clone --branch v0.35.0 https://github.com/zyvorai/zyvor-netra.git && cd zyvor-netra
helm upgrade --install netra ./helm/netra --namespace netra-system --create-namespace
kubectl -n netra-system rollout status deploy/netra --timeout=5m
kubectl -n netra-system port-forward svc/netra 30870:30870
```

Open <https://127.0.0.1:30870> and accept the self-signed certificate. Sign in as `admin`; the password is this install's API key:

```bash
kubectl -n netra-system get secret netra-auth -o jsonpath='{.data.api-key}' | base64 -d; echo
```

The clone is the latest release, so the chart and the published images match. The chart generates the keys on the first install and keeps them when you run the command again. If you do change a key with chart 0.35.0, restart the pods so they read it: `kubectl -n netra-system rollout restart deploy/netra daemonset/netra-agent`.

**Headless server.** The port-forward listens on the server's loopback only. Either tunnel to it from your own machine (`ssh -L 30870:127.0.0.1:30870 user@server`, then open the same URL there), or publish a NodePort and open `https://<node-ip>:30870`:

```sh
helm upgrade netra ./helm/netra -n netra-system --reset-then-reuse-values \
  --set service.type=NodePort --set service.nodePort=30870
```

A NodePort is reachable by anyone who can reach the node, so limit it with a firewall.

Netra starts in **observe** mode. Note that [auto-capture](docs/capture.md) is on by default and can save packets, including cleartext, when it sees critical drops; add `--set alerting.autoCapture.enabled=false` to turn it off.

More: [Install guide](docs/install.md) (dependencies, `netractl`, NodePort, Cilium) · [Run without Kubernetes](docs/run-modes.md) · [Host readiness](docs/host-readiness.md) · [Signing in](docs/dashboard-login.md)

## Status and limits

- Observation and leased control are **GA**; [maturity](docs/maturity.md) lists what is on by default and what is opt-in.
- Enforcement is off until you take a lease; it returns to **observe** when the lease ends.
- **Auto-capture is on by default** and can save packets, including cleartext.
- Netra does not copy payloads to userspace by default. L7 and TLS plaintext sampling are opt-in.
- DNS parsing covers ordinary UDP/53 only; no DoH, DoT, QUIC parsing, ECH decryption or TCP stream reassembly.
- TLS SNI, HTTP Host and DNS names need Linux 5.17 or newer.
- Process-name rules apply to new connections; they do not end established sockets.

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
