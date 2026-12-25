# LeasedDeny: leased deny rules with kubectl and GitOps

`LeasedDeny` (`netra.zyvor.dev/v1alpha1`, cluster-scoped, short name `ldeny`) asks for deny rules that end by themselves. It is the Kubernetes form of a [denyset](denyset.md): the controller applies it through the same plan, lockout check, [lease safety rails](lease-rails.md) and store write as `POST /api/v1/ebpf/denysets/apply`.

It is off by default:

```sh
helm upgrade --install netra helm/netra --set leasedDeny.enabled=true --set persistence.enabled=true
```

This installs the CRD, the controller's RBAC and sets `NETRA_LEASEDDENY_ENABLED=true`. In HA mode only the leader runs the loop (every 5 seconds, `NETRA_LEASEDDENY_INTERVAL`).

```yaml
apiVersion: netra.zyvor.dev/v1alpha1
kind: LeasedDeny
metadata:
  name: inc-4411-c2
spec:
  ttl: 30m                       # 1m..24h, counted from creation
  rules:                         # up to 100; one of cidr, ip, port+protocol
    - cidr: 203.0.113.0/24
      direction: egress          # egress | ingress | both
    - ip: 198.51.100.7
      direction: both
    - port: 4444
      protocol: tcp              # tcp | udp | any
      direction: egress
```

## Lifetime

One resource is one lease.

- It ends at `metadata.creationTimestamp + spec.ttl`. A controller that was down, or a resource that had to wait, gets only what is left.
- It is **never renewed or granted twice**: not by a re-sync, not by wiping its status, not after someone removes its rules, not after the controller loses its state.
- `spec` is immutable. To deny again, or for longer, create a new resource. In a Git repository give it a new name, as you would a Job; an expired object left in Git stays `Expired` and does nothing.
- **Deleting** the resource removes its rules on the next pass, also when it was deleted while the controller was down. There is no finalizer, so deletion never hangs.
- Deleting and re-creating a resource is a new request with a new lease. Do not use a sync option that replaces objects (Argo CD `Replace=true,Force=true`, `kubectl replace --force`) on these.

The controller never changes observe or enforce mode. In observe mode the rules are staged and `status.mode` says `observe`.

## Status

`kubectl get ldeny` shows phase, reason, active rules, mode and expiry. Conditions are `Ready` and `Expired`.

| Phase | Reason | Meaning |
|---|---|---|
| `Active` | `Active`, `PartiallyRevoked` | rules are held. `PartiallyRevoked`: some were removed outside the resource (`Ready` is `False`) |
| `Pending` | `RuleConflict` | a rule already exists or is leased by another owner. Nothing is applied, not even the other rules |
| `Pending` | `lease_rail_*` | a safety rail refused it |
| `Pending` | `RiskConfirmationRequired` | a rule likely cuts off a protected destination; `spec.confirmRisk: critical` is needed, as the API needs a confirm header |
| `Pending` | `BreakGlassNotAllowed`, `StateChanged`, `ApplyFailed` | see the message |
| `Expired` | `Expired` | the window ended |
| `Revoked` | `LeaseRevoked` | the rules were removed through the API, console or CLI. The operator wins |
| `Revoked` | `LeaseLost` | status says it was granted but the controller has no record (state lost) |
| `Invalid` | `InvalidSpec`, `SpecChanged` | rules, if any, are removed |

`Pending` is retried until the window ends.

Run the controller with persistence. Without `NETRA_STATE_FILE` a restart drops every rule it holds, and they are reported `LeaseLost` rather than re-added.

## Safety rails

All `NETRA_LEASE_*` rails apply. The actor rate rail counts every `LeasedDeny` in one bucket, because the controller cannot tell who created one. A refusal is written to the lease timeline and audit log once per resource, not on every retry. With no rail configured, the only check is the `confirmRisk` one above: **set the rails and `NETRA_PROTECTED_DESTINATIONS` before handing out create access.**

## Break-glass

`spec.breakGlassReason` (8 to 200 characters) waives the catch-all and protected-destination rails, and only those, when the operator has set `leasedDeny.allowBreakGlass=true`. It is off by default, and then a resource that carries the field is refused (`BreakGlassNotAllowed`) whether or not a rail would trip.

A waiver is recorded on the lease timeline and as audit event `ebpf.denyset.breakglass`, with the actor `crd:<name>`, the owner `crd:<name>/<uid>`, the rail codes and the reason. **Netra cannot know which person created the object**; the Kubernetes API server audit log does. Match the two by name and UID.

RBAC cannot restrict a single field, so limit who may set it with an admission policy, for example:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: leaseddeny-break-glass}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - {apiGroups: ["netra.zyvor.dev"], apiVersions: ["v1alpha1"], operations: ["CREATE"], resources: ["leaseddenies"]}
  validations:
    - expression: "!has(object.spec.breakGlassReason) || 'netra-break-glass' in request.userInfo.groups"
      message: only the netra-break-glass group may set breakGlassReason
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: leaseddeny-break-glass}
spec: {policyName: leaseddeny-break-glass, validationActions: [Deny]}
```

With GitOps the creating user is the GitOps controller, so this policy blocks break-glass from Git unless that service account is in the group.

## Who may create one

Creating a `LeasedDeny` drops traffic on every node, so it is as powerful as the Netra operator role. The chart grants authors nothing and aggregates nothing into `admin` or `edit`. Grant it on purpose:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: netra-leaseddeny-author}
rules:
  - apiGroups: ["netra.zyvor.dev"]
    resources: ["leaseddenies"]
    verbs: ["get", "list", "watch", "create", "delete"]
```

The controller itself has only `get` and `list` on `leaseddenies` and `patch` on `leaseddenies/status`.

## Turning it off

Setting `leasedDeny.enabled=false` or uninstalling keeps the CRD and the objects. Rules already granted are not removed by deleting an object any more; a controller that keeps its state still removes them when their lease ends. Delete the resources first to remove the rules at once.
