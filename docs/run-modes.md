# Run Netra as a service or in containers

Besides Kubernetes ([`deploy/`](../deploy/README.md) and the Helm chart), Netra runs on a plain Linux host as systemd services, with Docker Compose, or with rootful Podman Quadlet. Pick **one** mode per host: they share the BPF pin directory and port 30870.

> **Status.** The systemd units and install script, the Compose file (Docker Compose and `podman compose`) and the Quadlet files were run on **one** kind of host: an Ubuntu 24.04 arm64 VM, kernel 6.8.0-155, systemd 255, Docker Compose 2.40.3, Podman 4.9.3, a single node. See [What was verified](#what-was-verified) for what passed and what was not tried (amd64, SELinux distributions, agents on other hosts, older kernels).

The controller is unprivileged. The agent loads and attaches eBPF programs, so it needs root (or `CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, `CAP_SYS_RESOURCE`) and the host's PID, network and cgroup view, like the Kubernetes DaemonSet (privileged, `hostNetwork`). Prerequisites are in [`install.md`](install.md) and [`host-readiness.md`](host-readiness.md).

## Credentials

Two keys are required, they must differ, and they live only in env files (mode 0600) that you create from the shipped `*.env.example` files, which hold `REPLACE_ME` placeholders. Nothing here generates, prints or bakes in a secret; images carry none. Generate them yourself:

```bash
openssl rand -hex 32   # NETRA_API_KEY (operator, UI, API)
openssl rand -hex 32   # NETRA_AGENT_KEY (every agent, and the controller)
```

`netrad` itself refuses to start with a `REPLACE_ME` API or agent key, however it is run. The systemd units, the Quadlet files and the Compose file also refuse to start while a placeholder remains (Compose checks `controller.env`; an agent left with a placeholder key is rejected by the controller). `NETRA_ALLOW_UNAUTHENTICATED=true` exists for throwaway labs only.

## systemd

Files: [`deploy/systemd/`](../deploy/systemd) and [`scripts/install-systemd.sh`](../scripts/install-systemd.sh).

Building on the host needs Go (the version in `go.mod`), Node.js with npm, `make`, `clang` and the kernel headers (`linux-libc-dev` on Ubuntu).

```bash
make build bpf                                 # binaries, web UI, eBPF objects
sudo ./scripts/install-systemd.sh install all  # or: controller | agent
sudoedit /etc/netra/netrad.env /etc/netra/netra-agent.env
sudo systemctl enable --now netrad netra-agent
```

The script installs `netrad`, `netra-agent` and `netra-doctor` into `/usr/local/bin`, the ten eBPF objects into `/opt/netra/bpf`, the web UI into `/usr/local/share/netra/web`, the units into `/etc/systemd/system` and the env files into `/etc/netra`. It creates the `netra` system user for the controller, never overwrites an existing env file, never starts a service, and supports `--bin-dir`, `--bpf-dir`, `--web-dir`, `--prefix` and `--root DIR` (stage into a directory, no user, chown or systemctl). Install on the agent-only hosts with `install agent`; point `NETRA_SERVER` at the controller and set `NETRA_LISTEN`/TLS on the controller accordingly.

- `netrad.service` runs as `netra` with an empty capability set, `StateDirectory=netra` (`/var/lib/netra`: `state.json`, `metrics`, `auto-capture`), a strict filesystem and kernel sandbox, and reads optional rule files from `/etc/netra/metricalert.d` (47 built-in metric alert rules apply without it).
- `netra-agent.service` runs as root with `LimitMEMLOCK=infinity` (BPF map memory counts against it; `netra-doctor` warns at the 8 MiB default), `Restart=always`, and `ExecStartPre=netra-doctor`, which exits 2 and blocks the start when a required check fails. Its hardening is deliberately light so the host `/sys`, `/proc` and namespaces stay visible. Its bounding set is `CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_SYS_RESOURCE`: on a live host `BPF`+`PERFMON`+`NET_ADMIN` attached the same 19 hooks as an unrestricted agent, and `BPF`+`PERFMON` alone could not load the cgroup sockops programs. `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` are not in the default set; add them if process metadata (exe hash) is missing, an effect that was not measured. **Two Netra agents on one host share `/sys/fs/bpf/netra`: set `NETRA_BPF_PIN` to a different directory for the second, and never run `uninstall --purge` on a host with another Netra, because it removes that directory.**
- If the controller is silent for `NETRA_FAILSAFE_AFTER` (60 s) the agent falls back to observe and switches off NetPol, the shield and connection-rate caps.
- With `NETRA_INTERFACES` unset, the node isolation program is still attached to the default-route interface; it filters nothing until you give the node a policy ([node-isolation.md](node-isolation.md)).

Remove with `sudo ./scripts/install-systemd.sh uninstall all`. It keeps the env files, `/var/lib/netra` and the BPF pins; `--purge` removes them too.

## BPF pins persist

The agent pins its maps under `NETRA_BPF_PIN` (default `/sys/fs/bpf/netra`). After the agent stops, **those pins stay** (82 map pins were left in a live run): bpffs keeps them until reboot or until you remove them. The units leave them in place on purpose, so a restart reuses the maps. Only maps are pinned, so stopping the agent detaches its programs (confirmed with `bpftool prog` on kernel 6.8). To start from nothing, with the agent stopped:

```bash
sudo rm -r /sys/fs/bpf/netra   # unlinks the pins only; touches nothing Cilium owns
```

Never remove pins outside `/sys/fs/bpf/netra`; they may belong to Cilium.

## Docker Compose

Files: [`deploy/compose/`](../deploy/compose) (`compose.yaml`, `controller.env.example`, `agent.env.example`). Images are `ghcr.io/zyvorai/netra` and `ghcr.io/zyvorai/netra-agent`.

```bash
cd deploy/compose
cp controller.env.example controller.env && cp agent.env.example agent.env
chmod 600 *.env      # then replace every REPLACE_ME (the *.env files are git-ignored)
docker compose up -d   # or: sudo podman compose up -d
```

The controller runs non-root (65532), read-only, with all capabilities dropped, publishes `127.0.0.1:30870` and keeps state in the `netra-state` volume (a one-shot `state-init` service refuses placeholder keys and sets its ownership, because the distroless image has no shell). The agent is `privileged`, with `pid: host`, `network_mode: host`, `cgroup: host`, unlimited `memlock`, bpffs mounted read-write (`rshared`) and cgroupfs and tracefs mounted read-only. The images are distroless, so there is no in-container `netra-doctor`: run it from the host install first.

## Podman Quadlet (rootful)

Files: [`deploy/quadlet/`](../deploy/quadlet). Rootless Podman cannot load these programs.

```bash
sudo install -d -m 755 /etc/netra
sudo install -m 600 deploy/compose/controller.env.example /etc/netra/controller.env
sudo install -m 600 deploy/compose/agent.env.example /etc/netra/agent.env
sudoedit /etc/netra/controller.env /etc/netra/agent.env
sudo cp deploy/quadlet/*.container /etc/containers/systemd/
sudo systemctl daemon-reload && sudo systemctl start netra-controller netra-agent
```

Quadlet generates `netra-controller.service` and `netra-agent.service`; they start at boot through `WantedBy=multi-user.target`. The controller's state is the bind mount `/var/lib/netra`. The agent runs `--privileged --pid=host --cgroupns=host` on the host network with the same mounts as Compose. Requires Podman 4.4+; check `systemctl status` and `journalctl -u netra-agent` first, and run `/usr/lib/systemd/system-generators/podman-system-generator --dryrun` to see the generated units.

## Kubernetes

Unchanged: [`deploy/README.md`](../deploy/README.md) for plain manifests, the Helm chart for HA.

## What was verified

On the VM described at the top:

| | systemd | Docker Compose | Quadlet |
|---|---|---|---|
| Starts; `/readyz`, authenticated `/api/v1/status`, one agent in observe | yes | yes | yes |
| A deny rule under an enforce lease blocks a connection; observe restores it | yes | yes | yes |
| Placeholder keys refuse to start | yes | yes (controller keys) | yes |
| Comes back after a reboot | yes | yes | yes |
| Stopping the agent detaches its programs; the map pins remain | yes | yes | yes (programs) |

Also verified for systemd: `systemd-analyze verify`, `systemd-analyze security netrad` (3.0), a wrong agent key is rejected with 401, TLS on a non-loopback listener with a self-signed certificate (agent with `NETRA_TLS_INSECURE=true`), uninstall with and without `--purge`, reinstall keeping env files, and `--root` staging. Restarting the agent re-applies a running enforce lease; restarting the controller returns the datapath to observe, by design. With the controller stopped for more than `NETRA_FAILSAFE_AFTER`, the agent logged that it forced observe. `podman compose` was run with the Docker Compose plugin as its provider (start and teardown only); `podman-compose` was not tried.

Not verified: amd64; Fedora/RHEL and SELinux; kernels older than 6.8; an agent on a different host from the controller; publishing the container controller beyond loopback; `NETRA_INTERFACES`/XDP layers; process metadata and the exe-hash gate under the unit's capability set.

To check your own host: `sudo netra-doctor`, `curl -s localhost:30870/readyz`, `NETRA_URL=http://127.0.0.1:30870 NETRA_API_KEY=... netractl status` (netractl defaults to `https`), then `sudo bpftool cgroup tree` while the agent runs and after it stops.

## Known limits outside Kubernetes

The controller still tries to read the Kubernetes pod list for each node and logs a `load node workload inventory` warning on every agent sync (every few seconds). It is harmless, but noisy in the journal.
