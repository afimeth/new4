# New4U.OS app plan

- **DECIDED** — “Deep system. Simple product. Visible proof.” Start the app with an all-platforms goal, Rust as the main frame, and GPUI as the native desktop target. Owner is the root-authority role within an installed environment.
- **PROPOSED** — Stage A targets a same-origin local web/PWA backed by Rust application services and Realmdoor. Stage B reuses those services from GPUI. V0 includes the paired phone approval path. Native mobile effects are a later capability. Platform support and installability require separate evidence. See product brief 012 §§1–3 and topology brief 014 decisions 1 and 3.
- **PROPOSED** — B0 records the checkout baseline. B1 specifies the versioned API and exercises schema fixtures. The first T0 brick exercises a Node CLI read and local receipts. B2 adds the local web shell. **NOT_TESTED** applies to every V0 acceptance row below. The [decision ledger](DECISIONS.md) records the owner’s product thesis and decision provenance.

## B0 baseline

**PROPOSED** — The topology and T0 work started from a clean `app/` tree with an app-only single-writer lease.

**PROPOSED** — Baseline HEAD was `413776d43e22e38feeef7929a27f9d7e0144ad7f`. The worktree was clean before this brick and HEAD had no `app/` entry. These are checkout observations. Runtime claims below come from source inspection. **NOT_TESTED** in this brick.

| Runtime piece | Checkout observation and app integration point |
| --- | --- |
| Realmdoor gateway | **PROPOSED** — The Node gateway advertises `new4_node` and enumerates tool names, and its authenticated dispatch runs authorization before local or forwarded operations. `new4_receipts` gives recent scoped metadata. The app needs a strict, restricted caller context and a redacted, durable correlation layer. A tool name alone cannot certify capability health; the context-free path in `Gateway.execute` is outside the app boundary. Existing ASKO covers scoped shell effects, so the app checkpoint needs a separately verified broker integration. [Gateway tools and dispatch](../realmdoor/src/realmdoor.mjs#L148), [ASKO authorization](../realmdoor/src/credentials.mjs#L91), [gateway trust limits](../SECURITY.md#L63). |
| `new4ctl` | **PROPOSED** — The Rust CLI provides receipt-chain `verify` and configured `mesh status` / `mesh prove`. The status path probes a configured node; the proof command runs its own marker operation. These are diagnostics. The first-run task will use a typed read-only call and the app-owned work lifecycle. [CLI](../crates/new4ctl/src/main.rs#L21), [mesh implementation](../crates/new4ctl/src/mesh.rs), [transport](../crates/new4ctl/src/transport.rs). |
| `receipt-adapter` | **PROPOSED** — Verifies complete Realmdoor JSONL rows and an optional cursor anchor before ingestion. It maps receipts to redacted, deterministic Alexandria events, using the source `operation_id` when present. App work links must be added explicitly, including for reads whose broker rows lack an operation ID. [Receipt mapping and ingest](../receipt-adapter/src/adapter.mjs#L20), [adapter contract](../receipt-adapter/README.md). |
| Alexandria | **PROPOSED** — `time.db` holds append-only event history, `heartbeat.db` holds freshness observations, and `consciousness.db` holds bounded context candidates. Alexandria supplies evidence and context. The app derives authority from the authenticated Realmdoor policy path. [Database roles and limits](../alexandria/README.md), [library exports](../alexandria/src/index.mjs). |

- **PROPOSED** — Product brief 012 §4 records a prior observation of an untracked static public showcase and a separate contact service. **NOT_TESTED** — No local export or provenance hash was available in HEAD, and this brick made no live check. Owner-controlled, read-only capture and hashing remain pending for the separate public-site baseline.
- **PROPOSED** — Keep the runtime track's receipt-anchor, truncation, and canonicalization release gates open. **PROPOSED** — The current repo documents unsigned hash chains and limited detection of rewritten history. Publish app evidence at the observed verification grade. [Receipt integrity limits](../SECURITY.md#L7).

## App folder tree

**PROPOSED** — The CLI and browser shell exercise the local T0 contract.

```text
app/
├── DECISIONS.md
├── PLAN.md
├── contract/
│   ├── api.md
│   ├── schema.json
│   ├── contract.test.mjs
│   └── schema-validation.mjs
├── runtime/
│   ├── capability-probe.mjs
│   ├── t0.mjs
│   ├── t0.test.mjs
│   ├── server.mjs
│   ├── server.test.mjs
│   ├── web-work.mjs
│   └── fixtures/probe-off.json
├── web/
│   ├── index.html
│   ├── app.css
│   └── app.js
└── acceptance/     [proposed B4/B5] fresh-host and platform verification
```

## First screen

**PROPOSED** — Keep the composer and current work primary, with node health and evidence progressively disclosed. The no-provider route runs a real bounded local read-only task. **PROPOSED** — The transition labels tie the first screen to durable runtime states and the approval boundary. **NOT_TESTED**.

```mermaid
stateDiagram-v2
    state "First run" as FirstRun
    state "No provider · local mode" as NoProvider
    state "Local node discovered" as LocalNode
    state "Work input" as WorkInput
    state "Plan and policy gate" as PlanGate
    state "Denied · ASKO checkpoint" as AskOwner
    state "Running" as Running
    state "Result and proof" as ResultProof
    state "Stopped or interrupted" as Interrupted
    state "Offline" as Offline
    state "Error" as Error

    [*] --> FirstRun
    FirstRun --> NoProvider: Local owner established without a provider
    FirstRun --> Offline: Local runtime unreachable
    NoProvider --> LocalNode: Authenticated local discovery
    NoProvider --> Offline: Runtime disconnected
    LocalNode --> WorkInput: Show health and the safe local task
    LocalNode --> Error: Policy or observation unavailable
    WorkInput --> PlanGate: Submit request and record work ID
    WorkInput --> Offline: Connection lost before response
    PlanGate --> Running: Review plan and authorize bounded read
    PlanGate --> AskOwner: Policy denies or requires approval
    PlanGate --> Offline: Connection lost
    PlanGate --> Error: Plan rejected or evidence unavailable
    AskOwner --> PlanGate: Record decision and recheck broker scope
    AskOwner --> WorkInput: Show decision receipt and return to composer
    AskOwner --> Offline: Connection lost
    Running --> ResultProof: Accepted artifact and correlated receipts
    Running --> Interrupted: Stop or recover after interruption
    Running --> Offline: Connection lost, work status unknown to UI
    Running --> Error: Runtime reports a failure
    ResultProof --> WorkInput: New request
    ResultProof --> Offline: Live refresh unavailable
    Interrupted --> PlanGate: Resume from reconciled checkpoint
    Interrupted --> WorkInput: Return to composer
    Offline --> FirstRun: Reconnect with onboarding incomplete
    Offline --> LocalNode: Reconnect with no active work
    Offline --> PlanGate: Reload saved plan
    Offline --> AskOwner: Reload pending checkpoint
    Offline --> Running: Reload running status
    Offline --> ResultProof: Reload accepted result
    Offline --> Interrupted: Reload stopped or interrupted status
    Offline --> Error: Reload failed status
    Error --> WorkInput: Recover or start a new request
    Error --> Offline: Runtime unreachable
```

**PROPOSED** — The offline shell marks prior observations stale and disables live actions. On reconnect it reads the durable work status. If a response to submission was lost, it resolves the original operation ID by retrying the identical submission against the runtime's deduplication record.

## PC and phone topology

**PROPOSED** — One PC anchors execution and one explicitly paired personal phone handles scoped approvals. The PC can finish the first offline T0 read with the phone absent. An effect that requires phone approval waits or is denied when the phone is absent. An eligible safe local fallback needs its own policy and owner consent. The phone is a separate principal. Additional paired nodes can extend the private, owner-hosted network.

| Tier | Capability and boundary | Release gate |
| --- | --- | --- |
| T0 | Minimum-permission host runtime with a read-only starter, diagnostics, and separately allowed scoped operations. Compatible llama.cpp or Ollama adapters are optional. | V0 |
| T1 | An isolated PC VM with backend-specific provenance, resource limits, and privilege boundaries. Probe WSL2, Hyper-V, KVM/libvirt and Apple virtualization separately. Nested virtualization is a separate capability. | V0 on one verified backend |
| T2 | Optional Pro cloud VM using an authenticated broker for session/display. Verify tenant isolation, secrets, access, costs, egress, lifecycle, and disposal. | Separate V1/Pro gate |

```mermaid
stateDiagram-v2
    [*] --> Unassessed: Start with no verified capability
    Unassessed --> T0Verify: Consented host probe on an eligible PC
    Unassessed --> T0Unavailable: Host or policy unavailable
    T0Verify --> T0Ready: Read-only task verified
    T0Verify --> T0Unavailable: Probe or verification failed
    T0Ready --> T0Unavailable: Host or permission lost
    T0Unavailable --> NoRoute: No permitted backend for the task
    T0Unavailable --> T0Verify: Recheck host and consent
    T0Ready --> T1Unavailable: VM unsupported, disabled or unproven
    T0Ready --> T1Consent: VM backend eligible for a reviewed plan
    T1Consent --> T1Unavailable: Consent denied or expired
    T1Consent --> T1Provision: Broker approves exact plan
    T1Provision --> T1Verify: Workspace launched
    T1Provision --> T1Unavailable: Provisioning failed, reconcile
    T1Verify --> T1Ready: Isolation and operation verified
    T1Verify --> T1Unavailable: Verification failed, clean up
    T1Ready --> T1Unavailable: Health, policy or workspace lost
    T1Unavailable --> Fallback: Replan eligible work
    T0Ready --> T2Consent: Explicit V1 Pro request on eligible backend
    T0Ready --> T2Unavailable: Pro unavailable or outside V0
    T2Consent --> T2Unavailable: Consent denied or expired
    T2Consent --> T2Provision: Broker approves exact cloud plan
    T2Provision --> T2Verify: Brokered workspace launched
    T2Provision --> T2Unavailable: Provisioning failed, reconcile
    T2Verify --> T2Ready: Isolation and operation verified
    T2Verify --> T2Unavailable: Verification failed, clean up
    T2Ready --> T2Unavailable: Health, policy or session lost
    T2Unavailable --> Fallback: Replan eligible work
    Fallback --> T0Ready: T0 verified and sufficient, policy permits
    Fallback --> T1Ready: Verified local VM suffices for a T2 fallback
    Fallback --> NoRoute: No eligible fallback or required approval
```

**PROPOSED** — The diagram collapses backend failures into the corresponding unavailable route. The protocol retains `FAILED` as a distinct state. T0 can stay ready during T1 or T2 provisioning. Replan a permitted fallback with its own scope and evidence of the downgrade. Wait or deny for unmet isolation, missing consent, or unreconciled effect outcomes. Appending another node requires pairing and realm policy. Remote entry uses private authenticated routes. Public SSH and public VNC are prohibited.

## Installation and desired state

**PROPOSED** — `DISCOVER → PLAN → APPROVE → APPLY → VERIFY`.

1. **DISCOVER** presents scope, data read, privacy and retention, and expected duration for permission before probing. The first probe reads system counters and Linux VM indicators. A later platform probe may assess software and hypervisors under an expanded grant.
2. **PLAN** shows desired and actual capabilities, a versioned profile diff, packages and model provenance, license, download/disk and resource costs, privilege or reboot requirements, rollback, and the T0 fallback.
3. **APPROVE** gets separate consent for the exact consequential action or clearly bounded bundle. Realmdoor, ASKO and leases gate effects. Signup preferences select desired features.
4. **APPLY** checks scope and artifacts, uses idempotent operations and checkpoints, and makes approved changes in authorized locations. Denial closes the gate.
5. **VERIFY** checks installed, healthy, and used independently. Record failure, actual drift, and rollback or teardown receipts.

**PROPOSED** — The manifest pairs a versioned desired profile with actual observations, consent scope, provenance, model budget, receipts and drift revision. Its address is a SHA-256 digest over version and canonical body. See [the digest decision](DECISIONS.md#proposed). An OFF feature hard-denies dispatch. Compare saved revisions and display the permission, download and resource impact. Consequential changes need fresh consent. Keep observed drift, desired preference and planner recommendations distinct.

**PROPOSED** — Local model adapters report `NOT_AVAILABLE`, `INCOMPATIBLE`, `NEEDS_DOWNLOAD`, `READY` or `TESTED`. Assess free RAM/VRAM and disk, CPU/GPU backend, thermal/battery context, quantization and context budget before offering a model. Measure startup and inference to reach TESTED. Model download requires consent.

## First T0 brick

**PROPOSED / TESTED** — Run the built-in-only Node CLI with a user-chosen local data directory.

```sh
node app/runtime/t0.mjs probe --data <dir>
node --test app/
```

The CLI invocation explicitly requests a scoped local read. It creates one operation journal in the data directory and emits a work record and digest-addressed manifest. Use `--operation-id <id>` to replay the recorded output and `--profile <file>` to run with an explicit feature profile. The capability probe reads no personal files. The Linux VM observations are flags/presence checks. Full platform discovery, installer, Realmdoor integration, and phone and VM paths are **NOT_TESTED**. The [T0 CLI contract](contract/api.md#first-t0-cli-brick) defines flags, persistence, and failure behavior.

**PROPOSED / TESTED** — On Linux x86_64 with Node v26.13.1, `node --test app/` returned exit 0 for both test files. Running with `--test-isolation=none` reported 114 passing cases. The CLI tests checked the real output and receipt schema, the canonical digest, sibling and linked-path write boundaries, OFF denial, exact replay, changed-profile conflict, and an incomplete journal. This evidence is from the app-only working tree at base `317b632`.

## B2 local web shell

**PROPOSED** — Start the development launcher with Node and a port.

```sh
node app/runtime/server.mjs 4173
```

Open the loopback URL printed by the launcher, paste its one-time code, and run “Check what this computer can safely do.” The task card shows the result and its proof. Pass `--data <directory>` to keep using the same work journals after a restart. Without it, each launch uses a new temporary directory.

**TESTED** — The Node HTTP parser and handlers were exercised over in-memory streams, including the real read-only capability check, the two correlated receipts, request rejection, denial without a probe, and idempotent replay from disk.

**NOT_TESTED** — This workspace denied the IPv4 loopback bind with `EPERM`. Real TCP, browser rendering, narrow-screen layout, browser keyboard navigation, and HTTPS are unverified here. The [B2 transport and launcher contract](contract/api.md#b2-local-web-shell) records the HTTP exception.

## V0 acceptance matrix

**PROPOSED** — Required outcomes follow topology brief 014 A–H. Retain the exact commands, exits and redacted evidence per run. Use distinct provenance for reported tests, independent reproduction and direct user observation.

| ID | Concrete test and evidence | Status |
| --- | --- | --- |
| A | Install from a fresh PC profile with a generic owner role and no inherited identifiers. Record scoped scan consent and inventory, plan, approval, application and verification receipts. Exercise failed and denied installs. Verify exact cleanup and compare before/after OS state for unapproved edits. | **NOT_TESTED** |
| B | Run one real offline/no-provider T0 read-only task. Inspect durable work ID, result digest, and accurate connection and health. Restart and resume from the recorded state. Repeat on a laptop with VM capability unavailable. | **NOT_TESTED** |
| C | On one supported PC, verify T1 image provenance, launch the isolated VM, enforce resource limits and negative privilege/realm cases, run an approved read or no-op, and shut down. Compare baseline and post-state for drift and verify that unsupported VM hosts visibly fall back to T0. | **NOT_TESTED** |
| D | Pair a real personal phone and execute one approval and one denial end to end through the broker. Verify exact bindings, expiry, replay, disconnect and revocation, and show that a frontend action alone cannot override broker policy. | **NOT_TESTED** |
| E | Toggle features, inspect the profile and plan diff, prove OFF capabilities cannot dispatch and later opt-in requires renewed consent. Verify unknown capabilities display as untested. | **NOT_TESTED** |
| F | Use the single input on a desktop and a narrow phone view. Verify visible work states, node health and provenance-linked evidence against live runtime state. Test keyboard operation of all visible controls. | **NOT_TESTED** |
| G | Record OS, hardware, hypervisor, model adapter, SDK/package hashes, code commit, exit codes, receipts, private-data scan and negative paths. Label provenance `REPORTED_TESTED`, `INDEPENDENTLY_REPRODUCED`, or `USER_OBSERVED`. | **NOT_TESTED** |
| H | Independently reproduce the customer first run on a virgin host. Prior owner mesh evidence does not satisfy this gate. Close runtime B5 head anchoring, truncation detection and JS/Rust canonicalization with reproducible evidence before release. | **NOT_TESTED** |

## Next bounded acceptance work

- **T1** — Choose one supported PC backend after a scoped scan. Record the baseline and image hash, approve a disposable VM plan, enforce guest resource and privilege bounds, run one scoped read/no-op, and tear down. Compare the approved change set and post-state. On an unsupported host, confirm that the same work is replanned to T0 when permitted.
- **Phone** — Enroll a real PC and phone with owner-mediated pairing on a private path. Send one exact effect challenge and run separate approve and deny trials. Attempt wrong bindings, stale expiry, nonce replay, disconnect, and revocation with a bounded no-op effect. Verify broker decision receipts and that stale decisions produce no effect.

## Open owner decisions

- **PROPOSED** — Public deployment, public code or release artifacts, DNS changes, paid services, and license selection require separate owner approval. Approve platform support claims only after clean-host evidence for the proposed downloads.
- **PROPOSED** — Remote control and off-device routing are separate owner decisions. If approved, define which principals, nodes, effects, and data can cross the boundary. The first run stays local.
- **PROPOSED** — Owner decisions before enabling optional sync or destructive reset include default retention, the data eligible for export or sync, and which purge modes may delete user evidence. The v0 acceptance path assumes retained user content by default.
- **PROPOSED** — A real device effect demonstration, if wanted, needs distinct owner approval with exact scope and a rollback/receipt path. Public product copy also awaits review.
- **PROPOSED** — B2/B3 must settle the trusted local browser bootstrap, local TLS provisioning, and typed ASKO broker integration as engineering work. B0/B1 can proceed without those choices being shipped. The proposed wire behavior is in [the API contract](contract/api.md).
