---
title: Kernel Drop Telemetry
description: How egress instruments nftables drop rules with named counters and rate-limited NFLOG header sampling without altering policy enforcement.
---

# Kernel Drop Telemetry

Kernel drop telemetry (`components/egress/`) gives operators visibility into blocked outbound packets across both container egress sidecars and shared Fast Sandbox egress processes, while keeping default enforcement zero-overhead when disabled.

## Zero-Impact Verdict Instrumentation

When drop telemetry is `off` (the default), egress applies its `nftables` policy scripts unmodified. Enabling telemetry instruments only existing `drop` verdicts — no `accept` path or rule evaluation order ever changes:

- **Counter mode**: Attaches a reason-classified named `nftables` counter (`deny_set`, `port_deny`, `dot`, `doh`, `default_deny`, `established_revoke`, etc.) to each drop rule and exports deltas to the `egress.blocked.packets` metric. On Fast Sandbox, counters are shared by drop reason across subjects so kernel object count stays constant regardless of sandbox churn.
- **Sample mode**: Inserts rate-limited, non-terminal `NFLOG` rules immediately before the matching `drop` rule to sample up to 128 bytes of TCP `SYN` and UDP packets. The verdict applies regardless of the sampling limit, with a named counter only when supported.

## Capability Probing and Graceful Fallback

Both modes probe named counters in a temporary `nftables` table. In `sample` mode, egress also binds the namespace's `NFLOG` group and tests rate-limited logging in a separate transaction without counters. Each probe removes its table in the same transaction.

Without `nft_counter`, sampling can still run with plain `drop` verdicts. If the bind or logging probe fails, supported counters remain active. If neither feature is available, egress leaves the policy unchanged.

In Fast Sandbox multi-subject pods, sampled source IPs are mapped back to the owning sandbox UID in user space for structured audit logs without adding high-cardinality sandbox labels to exported metrics.

For configuration, audit record schemas, and operational limits, see the [Kernel Drop Telemetry guide](/guides/egress-drop-telemetry).
