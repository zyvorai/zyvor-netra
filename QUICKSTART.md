# Netra quick start

Operator CLI details (PATH install, self-signed TLS, `~/.netra`):
[`docs/netractl.md`](docs/netractl.md).

## Path A — Helm on an existing cluster

Any CNI; Cilium is not needed. You need `git`, `kubectl`, Helm 3.14 or newer and
a kubeconfig; the [README](README.md#quickstart) shows how to install Helm and
how to point it at K3s.

```bash
git clone --branch v0.35.0 https://github.com/zyvorai/zyvor-netra.git && cd zyvor-netra
helm upgrade --install netra ./helm/netra \
  --namespace netra-system --create-namespace
kubectl -n netra-system rollout status deploy/netra --timeout=5m
kubectl -n netra-system port-forward svc/netra 30870:30870
```

The chart generates the keys on the first install and keeps them when you run it
again. On a headless server, reach the port-forward with
`ssh -L 30870:127.0.0.1:30870 user@server` from your own machine, or see the
[README](README.md#quickstart) for a NodePort.

In a second terminal, `curl -skf https://127.0.0.1:30870/livez` checks the
controller. For the CLI, build `netractl` from source (releases carry no
binaries; this needs Go, see [Install](docs/install.md#dependencies)):

```bash
make install   # netractl → /usr/local/bin
export NETRA_API_KEY="$(kubectl -n netra-system get secret netra-auth -o jsonpath='{.data.api-key}' | base64 -d)"
netractl status
```

With netractl 0.35.0, run `netractl install` only for the first install: running
it again replaces the keys.

Open the UI at `https://127.0.0.1:30870` (self-signed TLS by default) and sign in as `admin` with this install's API key as the password (`kubectl -n netra-system get secret netra-auth -o jsonpath='{.data.api-key}' | base64 -d; echo`). Nav: **Overview**, **Pods**, **VMs**, **Network Health**, **Path Diagnostics**, **Drop Diagnostics**, **L7 Metadata**, **Surfaces**, **Features**, **Insights**, **Policies**, **Live flows**, **eBPF**, **Audit**.

- **Overview** — agents/datapath pulse plus Network Health score, L7 metadata, and Insights summary.
- **Pods / VMs** — pick a workload for scoped live flows, create/delete CNP rules, lock down / unlock.
- **Network Health** — TCP/DNS sockops health, anomalies, health score.
- **L7 Metadata** — TLS SNI / HTTP Host observation and leased SNI deny.
- **Insights** — dependency graph, behavior/rate baselines, drift, exposure scoring, review-only CNP drafts and remediations.
- **Policies** — guided builder + JSON workbench with preflight receipts.
- **Live flows** — Hubble stream plus `flows/summary` aggregates (verdicts, top destinations).
- **eBPF** — observe/enforce lease, scope, deny rules, workloads, topology.

## Path B — Remote full stack (K3s + Netra)

A host with no cluster gets K3s and Cilium with Hubble Relay, then Netra via Helm. A K3s that already runs another CNI keeps it, and Netra is installed without the Cilium integration. The images are built from your checkout. Also installs `netractl` on PATH and writes `~/.netra/env` for self-signed NodePort access:

```bash
./scripts/deploy-remote.sh HOST USER          # --k8s: only deploy to the K3s already there
# on the host:
netractl status
# if the pod did not pick up a same-tag image rebuild:
kubectl -n netra-system rollout restart deploy/netra
```

Or with the container helper:

```bash
./scripts/deploy-container.sh user@YOUR_HOST
```

## Path C — Local binaries

```bash
make install
go run ./cmd/netrad
netractl status
```

Requires reachable Kubernetes API. Hubble Relay is optional (`NETRA_HUBBLE_ADDR`, default `hubble-relay.kube-system.svc:80`).

### Smoke APIs

```bash
curl -skf -H "Authorization: Bearer $(cat ~/.netra/api-key)" https://HOST:30870/api/v1/status | head
curl -skf -H "Authorization: Bearer $(cat ~/.netra/api-key)" https://HOST:30870/api/v1/features | head
```

```bash
netractl status
netractl features list
netractl ebpf health
netractl ebpf l7
netractl flows summary --direction EGRESS
netractl insights summary
netractl explain --all --format json   # passive, read-only — see docs/explain.md
netractl ai brief                      # heuristic by default, no config needed — see docs/ai.md
```

## Suite note

Netra is the standalone eBPF counterpart to PacketWolf (Cilium-first). See
[`docs/packetwolf.md`](docs/packetwolf.md).
