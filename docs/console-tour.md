# A tour of the console

Every screenshot is from a lab deployment with synthetic data, in a light and dark pair that follows your theme.

[Back to the README](../README.md)

---

## A tour of the console

Four jobs, in the order you usually need them: **observe** what is happening, **diagnose** why, **monitor** it over time, **contain** it safely.

### Observe

Flows with pod and owner attribution, TCP health, DNS, TLS SNI and HTTP Host metadata, behavior baselines and drift. Live Hubble flows when Cilium is present. [Capabilities →](capabilities.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ux/console/connections-dark.webp">
  <img alt="The Investigate page listing sampled connections: blocked and passed outcomes, the pod and node each came from, source and destination, hook, and an Explain connection button on every row." src="ux/console/connections-light.webp">
</picture>

*Native connections: every sampled event with its workload, node and hook, and an **Explain connection** button.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ux/console/history-dark.webp">
  <img alt="Flows: filters for time window, namespace, pod, peer, protocol and app, above a flow history table showing workload, peer, protocol, process, packets and blocked counts." src="ux/console/history-light.webp">
</picture>

*Flow history without Hubble: who talked to whom, by which process, how many packets and how many were blocked.*

### Diagnose

**TCP path diagnostics** measure connect latency and transport pressure per workload, plus edge-observed handshake and RTT histograms that see NAT'd flows. [Path →](path-diagnostics.md) · [Edge intel →](edge-tcp-intel.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ux/console/path-dark.webp">
  <img alt="TCP path diagnostics: transport pressure and connect latency per workload, with edge TCP intelligence." src="ux/console/path-light.webp">
</picture>

**Congestion Map** colors every layer of the Linux network stack by its worst finding, cluster-wide. One click jumps to a capture on the offending node. [Kernel diagnostics →](kernel-network-diagnostics.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ux/console/congestion-dark.webp">
  <img alt="The Congestion Map: ingress and egress paths through the Linux network stack, each stage colored healthy, warning or critical, with a critical TCP accept queue and a warning on softirq backlog." src="ux/console/congestion-light.webp">
</picture>

**Drop Explain** answers "why was this dropped?" with kernel reasons and policy context. [Drop diagnostics →](drop-diagnostics.md) · [Drop info →](drop-info.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ux/console/drops-dark.webp">
  <img alt="Drop Diagnostics: a headline count of dropped packets, counters for kernel, softnet, policy, interface and qdisc drops, and attributed drops by reason such as NETFILTER_DROP and TCP_LISTEN_OVERFLOW." src="ux/console/drops-light.webp">
</picture>

**Packet Capture** streams a filtered, time-bounded capture live, color-coded by protocol, with pod and VM attribution, a Wireshark-style layered decode and hex dump. Auto-capture, on by default, also saves a bounded PCAP when a critical drop finding appears; it may contain cleartext and can be turned off. [Capture →](capture.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ux/console/capture-dark.webp">
  <img alt="Capture live view: a color-coded terminal feed of packets with source and destination pod names, protocol and length." src="ux/console/capture-light.webp">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ux/console/decode-dark.webp">
  <img alt="A live-view row expanded into a Wireshark-style decode: workload attribution, then Frame, Ethernet and IP layers with their fields." src="ux/console/decode-light.webp">
</picture>

*From a Congestion Map finding to a decoded live capture on the offending node, in about twenty seconds (recorded against synthetic data).*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ux/console/congestion-to-capture-dark.gif">
  <img alt="A recording of the console: a critical TCP accept queue finding on the Congestion Map, the stage detail, Capture on edge-02, a live packet feed, and one packet expanded into its layers." src="ux/console/congestion-to-capture-light.gif">
</picture>

More: [DNS, ICMP, behavior and rate insights](diagnostics-overview.md).

### Monitor

**Per-second metrics, zero config.** Every node streams host, network stack, conntrack, cgroup, process-group, eBPF datapath and per-workload RED series to the controller, kept at 1 s for an hour, 1 min for two weeks and 1 h for a year. The **Metrics** page charts every context live, with an anomaly ribbon on each chart. [Metrics →](metrics.md)

- **Anomaly detection** on every dimension (unsupervised k-means, stdlib Go), plus "what changed here" ranking for any time range you drag across. [Anomalies →](anomaly-detection.md)
- **Metric alerts** with Netdata-style rules and hysteresis, over 40 built in (CPU, memory, disk, interfaces, TCP, conntrack, workload RED, eBPF drops), sent through your existing Slack, webhook or PagerDuty channels. [Alerts →](metric-alerts.md)
- **Evidence behind every chart**: a spike links straight to the flows, drop reasons, TCP/DNS/HTTP boards and captures from the same window. Metrics and packets in one place.
- **App collectors** for nginx, Apache, HAProxy, Redis, memcached, Envoy, CoreDNS, etcd and any Prometheus endpoint, with optional discovery. [Apps →](app-collectors.md)
- **Export** to Prometheus remote write, OTLP or Graphite, and a read-only fleet roll-up across clusters.

Collectors are read-only, process groups use the kernel comm only (never argv or environment), and alerts never touch enforcement.

### Contain

Deny by IP, CIDR, port, DNS name, TLS SNI, UID or process, scoped to a namespace, pod, owner or label. Preview the blast radius first. Policy apply stays plan-token + risk confirm. [Firewall page →](firewall.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ux/console/firewall-dark.webp">
  <img alt="The Firewall page: mode enforce with 14 minutes of lease left, and a table of rules (CIDR, DNS, NetPol v2, port, rate) each with edit, history and delete." src="ux/console/firewall-light.webp">
</picture>

*Enforce is always under a lease: the header shows the lease time left, and every rule keeps its edit history with an undo.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ux/console/policies-dark.webp">
  <img alt="The Policies page: a Cilium workbench with GitOps drift status, a default-deny warning, and Preflight, Simulate against observed traffic, Server dry-run and Apply CRD actions." src="ux/console/policies-light.webp">
</picture>

**Preflight** compares the live policy, runs a Kubernetes dry-run and issues a five-minute one-shot receipt bound to the exact candidate. **Simulate** replays the candidate against observed traffic and shows what would be allowed, denied or unverified.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ux/console/preview-dark.webp">
  <img alt="Preflight result for a policy: a MEDIUM risk rating, a default-deny warning, GitOps reconciler status, and simulation rows marking observed connections as allowed, denied or unverified." src="ux/console/preview-light.webp">
</picture>

With Cilium enabled, **Pods** and **VMs** get one-click lock down / unlock through the same plan → receipt → apply path:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ux/console/lockdown-dark.webp">
  <img alt="The Pods page: an inventory across namespaces with one pod selected and its Entity panel showing Lock down, Unlock and Preflight." src="ux/console/lockdown-light.webp">
</picture>
