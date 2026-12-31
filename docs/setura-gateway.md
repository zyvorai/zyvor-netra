# Setura Gateway in front of Netra (Gateway API)

Netra can sit behind [Setura Gateway](https://github.com/zyvorai/zyvor-setura-gateway)
through the Kubernetes Gateway API. Any Gateway API implementation works the
same way. It is off by default and changes nothing about how Netra
authenticates: the API key, agent key and mTLS settings are the same with or
without the gateway. The gateway adds TLS termination, hostname routing and
edge policy in front of the controller.

Node agents keep talking to the `netra` Service directly; only the API/UI
goes through Setura.

## Install the gateway

The cluster needs the Gateway API CRDs (1.4 or later, which serve
`BackendTLSPolicy` as `v1`) and the Setura controller (GatewayClass `setura`,
controller `zyvor.dev/setura-gateway`). If the CRDs are not there yet:

```bash
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.4.0/standard-install.yaml
```

Then, with the
[`setura` CLI](https://github.com/zyvorai/zyvor-setura-gateway):

```bash
setura gateway install --image ghcr.io/zyvorai/zyvor-setura-gateway:0.10.0 \
  --namespace setura-system | kubectl apply -f -
```

Then create a `Gateway` of class `setura` with an HTTPS listener for the hostname
you want to serve. The Gateway below is in `default` and Netra is in
`netra-system`, so the listener has to admit routes from another namespace:
`allowedRoutes` defaults to the Gateway's own namespace, and Netra's route would
not be accepted. `netra-example-com` is your own TLS Secret in `default`.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: setura
  namespace: default
spec:
  gatewayClassName: setura
  listeners:
  - name: https
    protocol: HTTPS
    port: 443
    hostname: netra.example.com
    tls:
      certificateRefs: [{name: netra-example-com}]
    allowedRoutes:
      namespaces: {from: All}   # or a Selector that matches netra-system
```

Add `--expose-gateway-ports` to the install if the listener uses a port other
than 80 or 443.

## Enable

The controller serves HTTPS by default, so the gateway has to verify the pod
certificate. Install Netra first, then give the gateway the certificate to trust
as a ConfigMap. The chart keeps its self-signed certificate in the Secret
`netra-tls` and reuses it across restarts and upgrades:

```bash
kubectl -n netra-system get secret netra-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > netra-ca.crt
kubectl -n netra-system create configmap netra-ca --from-file=ca.crt=netra-ca.crt
```

With your own certificate (`tls.existingSecret`), put the CA that signed it in
`ca.crt` instead. It has to be valid for `netra.netra-system.svc`. Recreate the
ConfigMap whenever that certificate is replaced.

Then save this as `netra-gateway.yaml`:

```yaml
gateway:
  enabled: true
  parentRefs: [{name: setura, namespace: default}]
  hostnames: [netra.example.com]
  backendTLS:
    apiVersion: gateway.networking.k8s.io/v1   # chart 0.35.0 defaults to v1alpha3
    caCertificateRefs:
    - {group: "", kind: ConfigMap, name: netra-ca}
```

```bash
helm upgrade netra ./helm/netra -n netra-system --reset-then-reuse-values -f netra-gateway.yaml
```

`--reset-then-reuse-values` (Helm 3.14 or later) keeps the values you installed
with. `gateway.parentRefs` is required when the gateway is enabled; the chart
fails fast without it.

The chart renders an `HTTPRoute` and a `BackendTLSPolicy` for the `netra`
Service. If a trusted gateway terminates TLS and the hop to the pod is plain
HTTP, set `tls.enabled=false` and `gateway.backendTLS.enabled=false` instead.

## WebSockets over backend TLS

Setura handles WebSocket and other Upgrade requests itself, and Netra's live
metric stream (`/api/v1/metrics/stream`) has been run through it as the front
door. No extra policy object is needed, so the chart no longer renders the
`BackendTrafficPolicy` of Envoy Gateway (`gateway.backendTrafficPolicy` is
removed).

## Streams

Live flow and metric streams are long-lived. `gateway.requestTimeout` defaults
to `"0s"` so the gateway does not cut them at a per-request timeout.

## Metrics from Setura

Netra's application collector can scrape Setura's Prometheus endpoint with the
generic `prometheus` kind; the ready-made `apps.yaml` is in the Setura
repository (`docs/netra.md`).

## Not covered

Setura is a front door here. Edge policy that Envoy Gateway offered as separate
policy objects (rate limits, IP allow lists) is configured in Setura itself
(`--rate-limit`, auth blocks), not through this chart.
