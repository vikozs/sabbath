# sabbath

A scheduled read-only window (a change freeze) for Kubernetes, k3s and OpenShift.
During the window, the API server itself declines mutating changes made by
non-exempt human subjects to gated resources, and lifts automatically when the
window ends. Reads are never touched.

Made for the Friday-and-weekend change freeze: no ad-hoc human changes land while
the people who could fix a breakage are gone, without anyone having to remember.

> Not affiliated with my employer. A personal tool, provided as-is under Apache-2.0.

## Read this first (the hazard)

**"Read-only cluster" must not mean "block all writes." A cluster with all writes
blocked is a dead cluster.** Leader-election Leases stop renewing, controllers
cannot write status, the HPA cannot scale, node heartbeats and token rotation
fail. You would be paging yourself within minutes.

sabbath therefore freezes **human-initiated changes to workload and config
resources** and, by default, **exempts everything that is not a human**: all
service accounts, all nodes, the control-plane components, plus a break-glass
group and the built-in admin groups (`system:masters`, and `system:cluster-admins`
on OpenShift). A user who is cluster-admin only through a ClusterRoleBinding is in
neither group: add them to the break-glass group, or list them in `exemptUsers`.
That one default is what keeps your controllers, operators, ESO, cert-manager and kubelet
working straight through the freeze. Two more safety rules follow from it:

- It only ever gates an allowlist of resource types, never `*`, and never
  `/status`, Leases or Events. `kubectl scale` by hand is gated; the autoscaler is
  a service account and is not.
- It ships in **warn mode**. Run it for a few Fridays and read what it *would*
  have blocked before you switch to enforce.

sabbath is a guardrail against routine risky changes, not a security control: a
determined cluster-admin can remove it, and that is intentional (see break-glass).

## How it works

Two decoupled parts:

- **Enforcement is a `ValidatingAdmissionPolicy`** (API-server-native, GA in
  Kubernetes 1.30 / OpenShift 4.17+). There is no webhook pod in the mutating
  path, so sabbath cannot become a cluster-availability dependency. If the
  controller below dies, the API server keeps enforcing the last known state.
- **The clock is a tiny controller** (`sabbath reconcile --loop`, the same binary)
  that computes whether the freeze is active from your windows + timezone and
  writes `active: true|false` into a ConfigMap the policy reads. This split exists
  because **CEL at admission has no access to wall-clock time**, so something
  outside the policy has to decide "is it Friday right now?".

```
schedule + timezone
      -> [ clock: sabbath reconcile --loop ] -> ConfigMap{active}
                                                     -> paramRef
   human kubectl apply -> API server -> ValidatingAdmissionPolicy
                                        (deny if active && gated && not exempt)
```

The `sabbath simulate` preview and the rendered policy CEL are generated from the
same decision function, so what you preview is what gets enforced.

## Install

Requires `oc` or `kubectl` on your PATH, pointed at the target cluster.

```bash
# See exactly what will be applied (no cluster contact):
sabbath render --mode warn

# Apply it (installs the policy, the param, and the clock; starts inactive):
sabbath install --mode warn

# Watch a few Fridays in warn mode, then switch on enforcement:
sabbath install --mode enforce
```

Installing again is how you change mode, backend or schedule. It keeps the live
freeze state, and removes what the previous mode or backend left behind, so
`--mode off` really stops enforcing.

`sabbath uninstall` removes the objects of both backends and keeps the namespace,
which may have existed before. Add `--delete-namespace` to delete it with
everything in it.

A release installs the controller image of its own version; override it with
`--image`.

Create the break-glass group (OpenShift example):

```bash
oc adm groups new sabbath-breakglass
oc adm groups add-users sabbath-breakglass <your-oncall-users>
```

## Everyday use

```bash
sabbath windows                 # the schedule and the next transitions
sabbath status                  # is it frozen right now? when does it lift?
sabbath status --cluster        # read the live freeze flag from the cluster

# What would happen to a given change at a given time:
sabbath simulate --at "Fri 18:00" --user alice --op UPDATE --resource deployments --group apps
sabbath simulate --at "Fri 18:00" --user system:serviceaccount:argocd:argocd-application-controller ...

# Break-glass during an incident (the clock will not re-freeze before --until):
# HH:MM is in the timezone sabbath was installed with, 24-hour clock.
sabbath lift --reason INC-4242 --until 22:00
sabbath resume                  # cancel the lift; the schedule takes over again
```

## Configuration

Flags cover the common knobs; a JSON file (`--config`) covers everything. Defaults:
weekend freeze `Fri 16:00 -> Mon 06:00` in `Europe/Ljubljana`, warn mode, all
service accounts and nodes exempt, `sabbath-breakglass` and `system:masters`
exempt, and a default gated resource set (workloads, config, RBAC, networking,
Routes, CRDs). Notable choices:

- **Freeze deploys too?** By default the CD controller is *not* frozen (only
  humans are). To also stop weekend GitOps syncs, gate its service account:
  `--gate-serviceaccount system:serviceaccount:argocd:argocd-application-controller`.
  If you only want to pause deploys, an ArgoCD **sync window** may be the better
  tool; sabbath's job is freezing everything a human might do by hand.
- **Timezone / windows:** `--timezone Europe/Ljubljana`,
  `--window weekend:fri:16:00:mon:06:00` (repeatable).
- **Exempt a namespace** from the freeze with the label `sabbath.io/exempt=true`.
  Namespace objects are gated themselves, so during a freeze the label cannot be
  added (nor a namespace deleted) by someone who is not exempt.

(Config files are JSON in this version; YAML support is a planned follow-up,
since the usual YAML libraries are not vendored to keep the binary dependency-free.)

## Version support and backends

sabbath has two enforcement backends, chosen with `--backend`:

- **`vap` (default)**: a `ValidatingAdmissionPolicy`. Needs Kubernetes 1.30 or
  newer (OpenShift 4.17+), where the `v1` API exists; use `webhook` on 1.28/1.29.
  No webhook pod in the mutating path, so it
  cannot become a cluster-availability dependency. Prefer this wherever the version
  allows it.
- **`webhook`**: a validating admission webhook, for clusters older than the VAP
  GA. It reuses the exact same decision logic, so the freeze semantics are
  identical. Because a webhook *is* in the request path, sabbath renders it with
  two replicas and `failurePolicy: Ignore`, so a webhook outage fails open (never
  blocks changes) rather than bricking writes. Pods are ready only once they have
  read the freeze flag, reload a renewed certificate by themselves, and log every
  request that is (or in warn mode would be) denied.

```bash
# Older cluster: install the webhook backend (cert-manager provides the TLS).
sabbath install --backend webhook --mode warn

# No cert-manager? Render, disable the cert-manager pieces, and supply your own
# serving Secret (sabbath-webhook-cert) and the caBundle on the webhook config:
sabbath render --backend webhook --config my.json   # set "webhookCertManager": false
```

Both backends are driven by the same clock and the same param ConfigMap, so
`status`, `simulate`, `lift` and `resume` work identically regardless of backend.
Run discovery on the actual cluster version before choosing; a webhook reintroduces
the availability dependency the VAP avoids.

## What sabbath does not do

- It does not block reads (get/list/watch never reach admission).
- It does not freeze service accounts, nodes, or the break-glass group by default.
- It is not an authorization boundary. It stops routine mistakes, not a determined
  operator.

## Build

```bash
make build     # single static binary
make test      # unit tests (schedule/DST, policy decisions, render, clock, cluster)
make snapshot  # goreleaser dry-run of the release artifacts
```

Releases publish six platform binaries (linux/darwin/windows x amd64/arm64), a
cosign-signed checksums file, and a multi-arch distroless image
`ghcr.io/vikozs/sabbath` used by the clock Deployment.
