# Running Netra on AWS (EKS)

**Status: written from the chart and the code, not yet run on a live EKS cluster.** The chart renders (`helm lint`,
`helm template` with the values below). Nothing here has been applied to a real cluster, and the repo's own docs say
the agent has not yet been run in a pod on a live node ([run-modes.md](run-modes.md)). Sections marked *unverified*
say so. The checks in [Verify](#verify) are how you confirm it.

## What you get

- A **controller** Deployment (API, UI, state on a PersistentVolume, HTTPS on 30870, key or OIDC auth).
- An eBPF **agent** DaemonSet. It is `privileged`, uses `hostNetwork` and mounts `/sys/fs/bpf`, `/sys/fs/cgroup`
  and `/dev/kmsg`. Images are multi-arch (amd64 and arm64, so Graviton works), signed and pushed to
  `ghcr.io/zyvorai/netra` and `netra-agent`.
- Netra calls no AWS API, so it needs no IAM role (no IRSA). Pulling from ECR uses the node role.

## What does not work

- **Fargate** cannot run the agent (privileged, host network, hostPath). Use EC2 node groups.
- **ECS**: there are no task definitions. Compose is the closest ([run-modes.md](run-modes.md)).
- **Amazon Managed Prometheus**: remote write sends no SigV4 signature. Scrape `/metrics` with your own Prometheus
  or the ADOT collector and let that write to AMP.
- **HA** needs a ReadWriteMany volume (`helm/netra/values-ha.yaml.example`); on EKS that is EFS, and no StorageClass
  for it ships here.

## 1. Check the nodes first

The agent needs cgroup v2, bpffs and BTF (practical baseline Linux 5.8; TCX needs 6.6). On a node of each AMI family
you plan to use, run [`netra-doctor`](host-readiness.md). Whether Amazon Linux 2023, Bottlerocket and the Ubuntu EKS
images pass has not been checked from this repo.

## 2. Images

The chart pulls from `ghcr.io/zyvorai`. To keep pulls inside AWS, copy both images to ECR (*unverified*):

```sh
aws ecr create-repository --repository-name netra
aws ecr create-repository --repository-name netra-agent
aws ecr get-login-password | docker login --username AWS --password-stdin <account>.dkr.ecr.<region>.amazonaws.com
for i in netra netra-agent; do
  docker buildx imagetools create -t <account>.dkr.ecr.<region>.amazonaws.com/$i:0.35.0 ghcr.io/zyvorai/$i:0.35.0
done
```

## 3. Secrets and install

```sh
kubectl create namespace netra
kubectl -n netra create secret generic netra-auth \
  --from-literal=api-key="$(openssl rand -hex 12)" --from-literal=agent-key="$(openssl rand -hex 32)"
```

Check the key names against `helm/netra/templates/secret.yaml` before you create it. To keep the values in AWS
Secrets Manager, sync them into a Kubernetes Secret with External Secrets Operator and name it in `auth.existingSecret`.
The chart ships no ExternalSecret. ACM certificates cannot be used inside the pod because ACM does not export
private keys; use `tls.existingSecret`.

```yaml
# values-eks.yaml
image:      {repository: <account>.dkr.ecr.<region>.amazonaws.com/netra,       tag: "0.35.0"}
agentImage: {repository: <account>.dkr.ecr.<region>.amazonaws.com/netra-agent, tag: "0.35.0"}
auth: {existingSecret: netra-auth}
persistence: {storageClass: gp3}      # EBS CSI driver; needs a gp3 StorageClass in the cluster
service: {type: ClusterIP}
```

Give the controller more than 256Mi of memory on a busy cluster: 256Mi was OOM-killed once (see the comment in `values.yaml`).

```sh
helm upgrade --install netra helm/netra -n netra -f values-eks.yaml
```

The agent trusts the controller's certificate by default only because `NETRA_TLS_INSECURE=true` is the default.
Turn on agent mTLS through cert-manager (`values.yaml`, `mtls`) before this carries real traffic.

## 4. Expose it

Keep it `ClusterIP` and use `kubectl port-forward`, or put an internal NLB in front. With the AWS Load Balancer
Controller, TCP passthrough keeps Netra's own TLS and auth in force (*unverified*):

```yaml
service:
  type: LoadBalancer
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-type: external
    service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: ip
    service.beta.kubernetes.io/aws-load-balancer-scheme: internal
```

There is no Ingress template, only a Gateway API HTTPRoute. An ALB needs an HTTPS backend and has to allow the
long-lived SSE and WebSocket streams.

## Verify

```sh
kubectl -n netra rollout status deploy/netra
kubectl -n netra get ds netra-agent         # DESIRED equals the number of nodes you expect
kubectl -n netra port-forward svc/netra 30870:30870 &
curl -sk https://127.0.0.1:30870/livez
```

Then open the dashboard and check the eBPF attachment status for each node.

## Open questions (need a real cluster)

- Which of the agent's hooks attach on each AMI, and whether Bottlerocket's SELinux or lockdown blocks privileged BPF.
- DNS on a host-network pod with the VPC CNI (`agent.server` is the documented workaround for flaky DNS).
- Coexistence with the VPC CNI or Cilium, and TCX/XDP behaviour on ENA interfaces.
