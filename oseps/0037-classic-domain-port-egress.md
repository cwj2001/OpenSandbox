---
title: Classic Egress Domain and Wildcard TCP Port Rules
description: Enforce TCP destination port scopes on exact and leftmost-wildcard domain allow rules in direct Classic dns+nft egress mode.
authors:
  - "@cwj2001"
creation-date: 2026-12-16
last-updated: 2026-12-16
status: draft
---

# OSEP-0037: Classic Egress Domain and Wildcard TCP Port Rules

<!-- toc -->
- [Summary](#summary)
- [Motivation and scope](#motivation-and-scope)
- [Public contract](#public-contract)
- [Enforcement model and lifecycle](#enforcement-model-and-lifecycle)
- [Failure, recovery, and readiness](#failure-recovery-and-readiness)
- [Compatibility, upgrade, and rollout](#compatibility-upgrade-and-rollout)
- [Test plan](#test-plan)
- [Alternatives](#alternatives)
<!-- /toc -->

## Summary

Allow Classic `dns+nft` policies to restrict an exact or leftmost-wildcard domain allow rule to specific TCP destination ports (for example, `db.internal` on `[5432]` or `*.example.com` on `[443]`). DNS answers populate timed IPv4/IPv6 `(IP, port)` `nftables` concat sets rather than whole-address allow sets. Portless domain enforcement, IP/CIDR port rules ([#2212][pr-2212]), Fast Sandbox, and all non-direct egress modes keep their current enforcement behavior.

## Motivation and scope

Today [`normalizePolicy`][policy-parse] (called by `ParsePolicy`), the [server schema][server-schema], and the [Python SDK model][python-model] reject any rule combining a domain target with `ports`. A portless domain allow grants address-wide access, subject to existing packet-level denies (DoT/DoH blocks, platform port caps, and explicit IP/CIDR denies).

- A user running Classic `dns+nft` allowed `httpbin.org` for HTTPS (`443`) and observed HTTP (`80`) reachable on the same host ([#2301][issue-2301]).
- Managed and private-cloud databases keep a fixed hostname and TCP port across IP failover, or expose distinct instances behind one proxy hostname on different ports. An IP/CIDR rule goes stale on failover; a port-only rule opens that port to unrelated hosts.

This proposal targets **direct Classic `dns+nft` sidecars** (Docker bridge and non-pooled Kubernetes) under `defaultAction: "deny"`, with `action: "allow"` on scoped domain rules. Server `[egress].mode` keeps its `dns` default and `disable_ipv6` keeps its `true` default; supporting AAAA concat sets does not enable IPv6 connectivity by default. Non-quarantine `[egress.scan_detection] mode = "detect"` remains eligible.

Out of scope for this release:

- Scoped domain `deny` rules and `defaultAction: "allow"` policies with scoped domain rules.
- Fast Sandbox (rejected fail-closed before enqueueing policy batches; per-subject scoped sets belong to a separate proposal).
- Credential Vault bindings authorized solely by a scoped domain rule (Vault requires transparent MITM and portless host-selector coverage).
- Non-direct Classic profiles and unsupported runtimes: `[egress.upstream_proxy]`, transparent MITM (`credentialProxy.enabled` or `OPENSANDBOX_EGRESS_MITMPROXY_TRANSPARENT`), `forward` mode, scan quarantine (`[egress.scan_detection] mode = "quarantine"`), `experimental` revision runtime, gVisor, and pooled Kubernetes.
- Combining `?dropEstablished=true` teardown with scoped domain rules or active scoped runtime state.
- UDP/QUIC (HTTP/3) port scoping and L7 hostname authentication.

## Public contract

```json
{
  "defaultAction": "deny",
  "egress": [
    {"action": "allow", "target": "api.example.com", "ports": [8443]},
    {"action": "allow", "target": "*.example.com", "ports": [443]}
  ]
}
```

With these rules, resolving `api.example.com` permits new TCP connections to its A/AAAA addresses on ports `443` and `8443` and denies port `80`. Removing `api.example.com` while keeping `*.example.com` retains TCP `443` for the remaining wildcard lease and revokes new TCP `8443` connections; established flows are not terminated.

**Defaults and domain syntax:**

- Omitting `defaultAction` defaults to `"deny"`. Scoped targets accept case-insensitive ASCII LDH labels (`[a-zA-Z0-9-]`, 1–63 bytes each, no underscores or leading/trailing hyphens; a single trailing root dot is stripped before length checks): dotted FQDNs of at least two labels (<= 253 bytes total, e.g. `api.example.com`, `db.internal`, or punycode A-labels) and leftmost wildcards over one or more labels (`*.` plus a 1–251 byte base, e.g. `*.example.com`, `*.internal`). Wildcards match one or more labels to the left of the suffix and never match the apex.
- Non-ASCII raw names, IP literals, single-label exact names, malformed labels, and all-numeric top-level labels are rejected. Classic scoped validation uses its own domain-pattern validator instead of `pkg/hostselector` (which rejects `*.internal`). When scoped rules are active, escaped wire presentation labels containing `\` are denied in `Evaluate` (`NXDOMAIN`, never forwarded upstream) and yield no grants in `DomainPermissions`.

**`ports` field contract:** omit `ports` for a portless rule. A non-empty list must contain 1–256 distinct integers in `1..65535`. Reject an explicit empty list (`ports: []`) with HTTP `400` at both server and sidecar ingress before merging or re-serializing a mutation (so `omitempty` cannot silently turn `ports: []` into a portless rule); this tightens validation for direct Classic sidecar API callers, who should omit `ports` for an unrestricted rule. Both OpenAPI specs keep `ports` as a non-nullable array on the wire; server and sidecar decoders continue to tolerate `ports: null` with a target as portless for legacy callers. Existing persisted files or env configs containing legacy portless rules remain readable; `ports` is never silently stripped.

**Rule evaluation:** DNS lookup admission (`NetworkPolicy.Evaluate`, existing) and per-destination-port grant computation (`NetworkPolicy.DomainPermissions`, proposed) evaluate domain rules in declaration order, with operator domain overlays (`deny.always`, `allow.always`) ahead of user rules. Formally, `DomainPermissions` scans matching domain rules in declaration order, unions ports from scoped allows, and stops at the first matching portless rule (`allow` yields Unrestricted; `deny` stops accumulation and returns any ports collected so far, or Denied if none). Platform port caps (`reachable.ports.cap`) compile to targetless L4 `nftables` denies rather than DNS first-match rules, so they block capped ports regardless of domain grants.

| Matching domain rules in declaration order | DNS lookup (`Evaluate`) | Effective grant (`DomainPermissions`) |
|---|---|---|
| `allow` `[443]` then `allow` `[8443]` | Allow | TCP `443`, `8443` |
| `allow` `[443]` then portless `deny` then `allow` `[8443]` | Allow | TCP `443` only |
| portless `deny` (including `deny.always`) then `allow` `[443]` | Deny (`NXDOMAIN`) | Denied |
| `allow` `[443]` then portless `allow` | Allow | Unrestricted (whole-address) |
| portless `allow` then `allow` `[443]` | Allow | Unrestricted (whole-address) |

**Shared-IP L4 boundary:** enforcement matches `(IP, TCP dport)` in `nftables`, not TLS SNI or HTTP `Host`. Static `deny_v4`/`deny_v6` rules still run ahead of `dyn_allow_tcp_v4/v6`, so DNS rebinding cannot use wildcard domain rules to open blocked private or operator-denied CIDRs. On shared IPs (CDNs, multi-tenant proxies, or multiple hostnames pointing to one VIP), a port stays open while any authorized source holds a live lease for that `(IP, port)`, and an unrestricted allow on the same IP grants address-wide access subject to packet-level denies. Domain-port rules do not provide L7 hostname authentication.

**HTTP mutation semantics:**

- `GET /policy` returns the last published user policy with each rule's `ports`; it does not assert live kernel state.
- Full replacement (`PUT /sandboxes/{sandboxId}/networkpolicy` in `specs/sandbox-lifecycle.yml` and internal `POST`/`PUT /policy` on the sidecar) validates the full policy with the Classic validator and keeps its existing no-teardown behavior (ignoring `dropEstablished`). `specs/egress-api.yaml` documents `GET`/`PATCH`/`DELETE /policy` (and adds `PUT` if aligned in step 3).
- Classic `PATCH` ([`mergeEgressRules`][classic-merge]) prepends incoming rules in request order; the first incoming rule per scope wins, and unmatched existing rules keep their order (including duplicates). A scope is `(target, unordered port set)`. Adding a scoped allow does not narrow an existing portless allow on the same target (use `PUT` to replace it), and patching a scoped rule onto an existing `defaultAction: "allow"` policy returns HTTP `400`. Fast Sandbox keeps its existing in-place/append merge (`pkg/policy.MergeRules`); step 3 updates `specs/sandbox-lifecycle.yml` to replace its stale sidecar in-place `PATCH` description and document the Classic vs. Fast Sandbox difference.
- Classic `PATCH` and `DELETE` target normalization (intentional mutation-identity change for Classic domain targets): trim whitespace, lowercase, and strip a single trailing root dot in domain scope keys. Today `mergeKey` only lowercases and sorts ports, and `DELETE` trims and lowercases without stripping trailing dots, so existing callers passing trailing-dot portless domain targets will now match their canonical dotless keys consistently with DNS lookup.
- `DELETE` keeps its target-level behavior (removes all rules for the named target); removing a single port scope uses `PUT`.
- `PATCH` and `DELETE` return HTTP `501` when `dropEstablished=true` conflicts with scoped rules (current or candidate) or active scoped runtime state, including a `DELETE` that matches no rules. Active scoped runtime state covers any live scoped lease, pending dirty-set repair, or unconfirmed scoped kernel state. A confirmed static apply clears dirty and unconfirmed state; retained live scoped leases keep it active until they expire or are dropped by a later apply.
- Installing a scoped policy while established-teardown rules remain effective (active or unconfirmed teardown state) returns HTTP `409 Conflict` without modifying persisted files. Once carried drops expire or become irrelevant and are cleared by an ordinary portless apply (or on sandbox replacement), installing a scoped policy succeeds.

## Enforcement model and lifecycle

```text
DNS query -> dnsproxy checks existing Policy.Evaluate(name)
               |
               +-> proposed Policy.DomainPermissions(name)
                     |-- Unrestricted -> dyn_allow_v4 / dyn_allow_v6 (whole IP)
                     +-- Scoped ports -> dyn_allow_tcp_v4 / dyn_allow_tcp_v6 (IP . tcp dport)
               |
               +-> nftables commits timed elements BEFORE returning DNS answer
```

`nftables` adds timed concat sets `dyn_allow_tcp_v4` (`ipv4_addr . inet_service`) and `dyn_allow_tcp_v6` (`ipv6_addr . inet_service`), with accept rules placed after `ct state established,related accept`, explicit static/port denies, DoT/DoH blocks, and the platform port floor. Add `nftables.Options.AllowDomainPorts`, defaulting to `false`, and enable it only for eligible direct Classic sidecars.

**Lease duration, refresh, and transitions:**

- Foreground DNS answers install or extend deduplicated `(IP, port)` elements via [`ClampTTL`][clamp-ttl] (`TTL + 60s`, clamped to `[60s, 360s]`). Foreground DNS admissions and background refreshes revalidate grants against the currently committed policy under lock before installing or extending leases.
- Established TCP flows continue uninterrupted after a dynamic set element expires because `ct state established,related accept` runs ahead of fresh-connection checks.
- [`StartDomainRefresh`][domain-refresh] revalidates tracked domains over previously learned addresses via `ResolveDomain` (merging A and AAAA lookups). It keeps the existing [`dynamic.go` bounds][domain-refresh-bounds]: up to `128` domains, `64` addresses per domain, `[15s, 45s)` jittered ticks, a `60s` refresh lead window, and exponential backoff up to `10m`.
- DNS replies retain their upstream TTLs. A cached address can outlive its `nftables` lease. New connections then fail until a successful DNS lookup or background refresh restores the lease.
- Lease expiration is tracked independently per source domain and `(IP, port)` tuple; the effective kernel deadline is the maximum deadline among currently authorized, unexpired sources. Removing or narrowing a source recomputes that deadline without extending any remaining source's lease.
- A scoped rule never creates a whole-address lease. Only an independently authorized whole-address source may receive whole-IP TCP renewal credit (`DomainPermissions(name).Unrestricted`); the existing IP-level connection tracker cannot attribute an established flow to a hostname.
- Policy and overlay transitions (`ApplyStatic` and dynamic operator overlay reloads, preserving nameserver/telemetry rules):
  - `portless -> scoped`: drops whole-IP lease retention for narrowed domains; new scoped connections wait for DNS learning (or retain existing live scoped leases if already present).
  - `scoped -> portless`: retains live leases still authorized by the replacement without promoting a scoped tuple into a whole-address lease.
  - `[443, 8443] -> [443]`: retains live `(IP, 443)` leases and drops `(IP, 8443)` from the replacement set without terminating established flows.
  - Shared-IP source removal: removing one domain keeps `(IP, port)` live while another authorized source still grants it.
  - Overlay reload (`deny.always` / `allow.always` / `reachable.ports.cap`): recomputes effective grants and retained leases on success; on failure, the published policy view stays unchanged (and any `ApplyUnknown` kernel failure follows the failure matrix below).

**Budgets:**

| Limit | Scope | Value | Behavior when exceeded |
|---|---|---:|---|
| Ports per rule | Existing (`normalizePorts`) | 256 | Rejected at validation (HTTP `400`) |
| Tracked domains / IPs per domain | Existing (`dynamic.go`) | 128 / 64 | Existing eviction / admission caps |
| Foreground DNS tuple expansion | Proposed, deduplicated `(IP, port)` | 1,024 | Whole batch rejected before `nft` commit; existing leases untouched; DNS returns `SERVFAIL` |
| Total tracked scoped tuples | Proposed, deduplicated kernel `(IP, port)` across `v4`+`v6` | 4,096 | Expired scoped tuples are pruned before enforcing the cap; on overflow, whole batch rejected before `nft` commit, existing leases untouched, DNS returns `SERVFAIL` |

The `4,096` cap bounds deduplicated kernel set cardinality (per-source user-space memory is verified via benchmarks). Background A/AAAA refreshes apply the `1,024` per-update cap independently per address family (`v4` and `v6`) over tuples that actually require extension; an overflowing refresh batch leaves existing leases intact and retries with backoff.

## Failure, recovery, and readiness

| Failure condition | HTTP / DNS / background response | Persisted file & published policy | Runtime state & `/healthz` |
|---|---|---|---|
| Deterministic validation, mode, or `dropEstablished` conflict | HTTP `400` / `409` / `501` | Untouched (checked before disk write) | Unchanged; readiness unchanged |
| File save failure or confirmed-unapplied `nft` error (`ApplyUnchanged`) | HTTP `500` | Roll back file to prior content; keep prior published policy | Unchanged; readiness unchanged |
| Static `nft` apply fails with unknown kernel effect (`ApplyUnknown`) | HTTP `500` | Prior published policy kept; file rollback attempted | Marks static state (and scoped state if scoped rules or sets were involved) unconfirmed; blocks new dynamic admissions fail-closed; non-blocking `/healthz` returns `503` until a confirmed static apply succeeds |
| File rollback fails after a failed save or `nft` apply | HTTP `500` | Disk and published memory policy may diverge (logged as error) | Keeps `/healthz` at `503` until a subsequent replacement confirms both persisted and runtime state |
| Scoped dynamic `nft` write fails with unknown effect | Foreground DNS returns `SERVFAIL`; background refresh retries with backoff | Unchanged | Marks scoped sets dirty without flipping `/healthz` to `503`; existing refresh ticker repairs via flush-and-restore of confirmed unexpired leases; repair failures keep sets dirty and never confirm unacknowledged leases |
| Whole-IP dynamic write fails with unknown effect while scoped state is active (or non-shutdown table removal fails with unknown effect) | Foreground DNS returns `SERVFAIL`; background refresh skips while static state is unconfirmed (shutdown teardown runs after HTTP/DNS stop) | Unchanged | Scoped-only set flush cannot reconcile `dyn_allow_v4/v6`, so static state is marked unconfirmed and new dynamic admissions are blocked; `/healthz` returns `503` until a confirmed static policy apply succeeds or readiness drives sandbox replacement |

A sidecar restart alone does not establish that a failed file rollback succeeded: empty or invalid policy files load as default-deny, unreadable files abort startup, and a valid unrolled-back candidate file loads on restart and becomes authoritative (`/healthz` returns `200`) once applied.

## Compatibility, upgrade, and rollout

**Shared-package protection:** `ParsePolicy` is shared by Fast Sandbox and `dns`-only Classic sidecars (which do not construct an `nftables.Manager`). Keeping `ParsePolicy` closed until a caller explicitly selects the validated Classic `dns+nft` path ensures domain-port rules remain rejected across all non-eligible entry points. For Credential Vault, a proposed `policy.HostCoverage` view compiles a fresh portless view once per candidate, applies full `AllowsEntireHostSelector` proof whenever domain-port rules are present (and in `FreezeForPolicy`), and preserves existing portless probe checks on non-revision Vault paths.

**Server and client compatibility:**

- The Python SDK rejects domain-port rules when decoding policy responses across its four adapter paths (`sync`/`async` × sidecar/lifecycle). The CLI uses the same SDK (`opensandbox>=1.3.1,<2.0.0`). Go, JavaScript, Kotlin (`NetworkRule.fromWire`), and C# (`NetworkPolicyCodec`) already accept domain-port rules on `GET`. Release compatible Python/CLI readers before enabling server-side writes. Until SDK write support lands, a read-back `NetworkPolicy` passed back into Python `create` or `PATCH` must still undergo strict write validation.
- Server validation separates rule syntax from backend/mode capability checks. Reject unsupported targets and modes listed in Scope—including Fast Sandbox create, snapshot restore (`composite_service.py`), and runtime `PUT`/`PATCH /sandboxes/{sandboxId}/networkpolicy`—with HTTP `400` synchronously before provisioning resources (in Docker, before [`_validate_volumes`][docker-volumes] can auto-create volumes). For Classic sandboxes, runtime `/networkpolicy` writes are proxied to the sidecar, which enforces the same capability checks.
- Classic `egress` resolves its effective mode (`dns` vs `dns+nft`, upstream proxy, transparent MITM, forward, scan quarantine) *before* loading initial env or persisted policy files, and waits until static `nft` rules and DNS callbacks are installed before serving scoped resolutions.

**Upgrade and downgrade:**

| Deployment mix | Behavior |
|---|---|
| New server + old sidecar | Do not enable domain-port rules on the server until compatible sidecar images are rolled out; an old sidecar rejects scoped `env` at startup and degrades a scoped persisted file to default-deny on restart. |
| Old server + new sidecar | Safe. Old servers reject domain-port writes on lifecycle APIs with HTTP `400` (direct sidecar requests follow the sidecar's capabilities); new sidecars preserve portless and IP/CIDR enforcement, with two intentional Classic ingress tightenings: trailing-dot target normalization on `PATCH`/`DELETE` and rejecting explicit `ports: []` with HTTP `400`. |
| Existing running sandboxes | Keep their original sidecar image and capabilities; no in-place migration required. |
| Downgrade | Replace scoped policies with portless or IP/CIDR policies before downgrading sidecar images. Never strip `ports` automatically. |

**Rollout order:**

1. **Client read compatibility:** relax `GET` response decoding in the Python SDK (keeping write validation strict) and bump the CLI's minimum SDK version before enabling writes.
2. **Classic backend (disabled by default):** land the Classic domain-port policy model, fail-closed guards across Fast Sandbox / Credential Vault / `nftables`, and the opt-in `dns+nft` concat-set backend with privileged kernel tests. Public APIs stay closed.
3. **Public API activation:** wire Classic mode detection, persistence, `POST`/`PUT`/`PATCH`/`DELETE`, pre-persistence validation, and `/healthz` `503` signaling in `egress`; then update OpenAPI specs, server backend/mode validation, enable `AllowDomainPorts` for direct Classic `dns+nft`, and publish docs.
4. **SDKs, CLI, and E2E:** add write support in Python, Kotlin, and C# SDKs (syncing Go and JavaScript contract tests), add explicit port syntax to the CLI (beyond `ACTION=TARGET`), and update cross-language E2E tests (gating existing unconditional rejection assertions by runtime/mode).

Active outbound TCP lease renewal via Linux CTNETLINK (with conntrack mark `0x40` and post-close reconnect grace) is kept as an independent follow-up unless review requires active TCP renewal parity before step 3.

## Test plan

| Area | Acceptance |
|---|---|
| Policy and guards (`-race`) | Cover declaration-order precedence, port union, omitted `defaultAction`, `*.internal` and DNS length/label/A-label limits, explicit `ports: []` rejection before serialization, Classic `PATCH`/`DELETE` trailing-dot normalization, and fail-closed mutation checks across Classic `nftables`, Fast Sandbox policy batch admission, and Credential Vault `HostCoverage`. Benchmark multi-rule port unions, 4,096-rule policies, and per-source user-space memory. |
| Privileged `nftables` (`OPENSANDBOX_NFT_TEST=1`) | Verify scoped DNS answers populate only `dyn_allow_tcp_v4/v6` and never `dyn_allow_v4/v6`; static `deny_v4`/`deny_v6` beat scoped sets; established TCP streams survive element expiry while new SYNs respect leases; `StartDomainRefresh` extends live addresses without admitting unlearned IPs; budget tests accept `1,024`/`4,096` tuples and reject `1,025`/`4,097` respectively (including duplicates and shared sources) without disturbing existing leases; verify all five policy/overlay transitions, different-TTL shared-IP source removal without extending remaining leases, shared-IP whole-IP tracker isolation, `dropEstablished` `501`/`409` lifecycle (including retained leases after `scoped -> portless`), and dirty-set repair. |
| Sidecar persistence and health | Verify startup and restart persistence (empty/invalid files default-deny, unreadable files abort startup, dynamic overlay reload) plus non-blocking `/healthz` `503` on unconfirmed static state or failed file rollback and recovery to `200` after a confirmed replacement. |
| Server, SDKs, CLI, and E2E | Verify Docker pre-volume rejection and Kubernetes `dns+nft` positive paths; verify synchronous HTTP `400` on Fast Sandbox create, snapshot restore, and runtime `PUT`/`PATCH /sandboxes/{sandboxId}/networkpolicy`, as well as `dns`-only sidecars, MITM, and upstream proxy; verify Python `sync`/`async` four-path `GET` read-back plus strict write rejection, CLI read/write flows, and cross-language E2E tests (gating prior unconditional rejection assertions by runtime/mode). |

## Alternatives

- **L7 TLS SNI inspection or transparent MITM:** SNI inspection can classify TLS connections by the client-supplied name, and transparent MITM can inspect HTTP `Host`, but neither covers non-TLS or pre-TLS database protocols (PostgreSQL `SSLRequest`, MySQL, Redis, custom TCP) without adding proxy and CA lifecycle dependencies to plain TCP egress.
- **Static resolution at policy load:** breaks on DNS failover, round-robin VIPs, and wildcard patterns.
- **One IP set per port:** multiplies `nftables` sets and rules linearly with distinct port counts instead of using two native concat sets (`v4`/`v6`).
- **Mandatory CTNETLINK active TCP renewal:** adds netlink conntrack parsing, SYN conntrack marking, and mixed-renewal state management on top of the core `dns+nft` data path; keeping it separate avoids coupling v1 delivery to connection-tracking renewal.

[pr-2212]: https://github.com/opensandbox-group/OpenSandbox/pull/2212
[issue-2301]: https://github.com/opensandbox-group/OpenSandbox/issues/2301#issuecomment-6895750082
[policy-parse]: https://github.com/opensandbox-group/OpenSandbox/blob/1107927a7c0b5784872c344646d919468a03bf40/components/egress/pkg/policy/policy.go#L198
[server-schema]: https://github.com/opensandbox-group/OpenSandbox/blob/1107927a7c0b5784872c344646d919468a03bf40/server/opensandbox_server/api/schema.py#L230
[python-model]: https://github.com/opensandbox-group/OpenSandbox/blob/1107927a7c0b5784872c344646d919468a03bf40/sdks/sandbox/python/src/opensandbox/models/sandboxes.py#L195
[clamp-ttl]: https://github.com/opensandbox-group/OpenSandbox/blob/1107927a7c0b5784872c344646d919468a03bf40/components/egress/pkg/nftables/dynamic.go#L386-L424
[domain-refresh]: https://github.com/opensandbox-group/OpenSandbox/blob/1107927a7c0b5784872c344646d919468a03bf40/components/egress/pkg/nftables/dynamic.go#L182-L214
[domain-refresh-bounds]: https://github.com/opensandbox-group/OpenSandbox/blob/1107927a7c0b5784872c344646d919468a03bf40/components/egress/pkg/nftables/dynamic.go#L32-L52
[classic-merge]: https://github.com/opensandbox-group/OpenSandbox/blob/1107927a7c0b5784872c344646d919468a03bf40/components/egress/policy_utils.go#L76-L145
[docker-volumes]: https://github.com/opensandbox-group/OpenSandbox/blob/1107927a7c0b5784872c344646d919468a03bf40/server/opensandbox_server/services/docker/docker_service.py#L709
