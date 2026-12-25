# Netra and its neighbours

How Netra compares with Cilium + Hubble and PacketWolf, and what runs next to it.

[Back to the README](../README.md)

---

## Netra vs Cilium + Hubble

![Netra vs Cilium + Hubble: eBPF visibility and a kill switch, keep your CNI](ux/readme-vs.jpg)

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

## Netra or PacketWolf?

Netra and **PacketWolf** cover the same eBPF territory from opposite directions. They are **counterparts, not a wired pipeline**.

| Choose **Netra** when… | Choose **PacketWolf** when… |
| --- | --- |
| CNI-independent observe + leased emergency kill-switch | Cilium is already the CNI of record |
| Path/Drop/Congestion diagnostics without a full platform | Full AutoPolicy / healer / operator stack |

Rules: [packetwolf.md](packetwolf.md) · [Suite placement](https://zyvorai.github.io/zyvor-netra/docs/core-concepts/packetwolf).

## Part of the Zyvor stack

| Product | Role next to Netra |
|---|---|
| **Netra** | Standalone eBPF network observability and leased emergency control, on any CNI |
| **[Paqtra](https://github.com/zyvorai/zyvor-paqtra)** | Next to Netra on Cilium clusters: Hubble flow tracing, drop explanations and policy preview |
| **[Rivora](https://github.com/zyvorai/zyvor-rivora)** | Next to Netra: CNI-independent eBPF L4 load balancer with XDP, Maglev and BGP |
| **[Zorvia](https://github.com/zyvorai/zyvor-zorvia)** | Next to Netra: KubeVirt VM platform; with Cilium enabled, Netra's VMs page shows KubeVirt VMs with live flows and lock down |
| **[netevd](https://github.com/zyvorai/zyvor-netevd)** | Next to Netra on hosts: netlink and eBPF network events into hook scripts and policy routing |

→ [zyvor.dev](https://zyvor.dev)
