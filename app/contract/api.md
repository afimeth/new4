# New4U.OS local API v1

**DECIDED** — An installed environment has an owner role. The authenticated environment membership establishes who holds that role. Identifiers and example data are generic.

**PROPOSED** — The local Rust runtime is the application service for the web/PWA and future GPUI clients. Realmdoor supplies policy and effect authority. The no-provider quickstart completes a bounded, real local read and produces visible evidence.

**PROPOSED** — This document specifies planned wire behavior, the local T0 CLI, and the B2 development shell. The endpoint selects the named schema under `$defs` in [schema.json](schema.json). The root union describes all complete payloads. Runtime checks enforce relationships, authentication, transitions and policy alongside shape validation. Contract fixtures and the CLI behavior listed below are **TESTED**. The product HTTPS transport and broker integration are **NOT_TESTED**.

**PROPOSED / NOT_TESTED** — The quickstart route probes the local node via an authenticated, scoped `new4_node` read and summarizes the safe projection. The planner can decline prompts outside the available typed routes.

## Transport and authority

- **PROPOSED / NOT_TESTED** — For v1 the local runtime serves the browser shell and API from one configured HTTPS loopback origin with a locally trusted certificate. Bind to loopback and validate the actual request authority against the exact configured host and port before routing any request, including bootstrap. Ignore forwarded host/scheme and other proxy overrides. Missing transport trust, an unrecognised host, or a non-loopback peer fails closed. Remote access and alternate browser origins require a separately approved protocol.
- **PROPOSED / NOT_TESTED** — Require `Sec-Fetch-Site: same-origin` and `X-New4-Client: v1` on all browser API calls. If `Origin` is present, require an exact scheme, host, and port match. Every POST additionally requires a present, exact `Origin` and `Content-Type: application/json`. Reject a missing required header, `Origin: null`, multiple origins, and unknown origins. There is no CORS access and cross-origin preflights are rejected. GET handlers never start, approve, resume, or stop work.
- **PROPOSED / NOT_TESTED** — Bootstrap via a short-lived, single-use proof from a trusted local launcher or OS-mediated owner confirmation. `POST /v1/session` consumes that proof atomically and issues an opaque host-only cookie (`__Host-new4_session`, `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`; no `Domain`). All other API calls require an authenticated, unexpired, unrevoked session. All other POST calls additionally require a matching session-bound CSRF token in `X-New4-CSRF`. Missing or invalid CSRF fails before work is recorded or dispatched. The session endpoints issue the token for in-memory use. Neither bootstrap proofs nor session tokens belong in URLs, service-worker caches, logs, or receipts. Loopback, origin, and request metadata checks are separate from local owner authentication.
- **PROPOSED / NOT_TESTED** — Authenticate and scope IDs, lookups, reads, and writes to the session principal and realm. Bind downstream requests to the authorized audience/node and strict Realmdoor credential. Use the authenticated gateway dispatch path with scoped credentials and the required leases. Native clients may use the same application services through an authenticated native boundary with the same realm, principal, policy, and receipt requirements. A revoked or unscoped credential, degraded policy store, or unavailable receipt path closes the gate.
- **PROPOSED / NOT_TESTED** — There is no generic shell, process, tool proxy, URI fetch, filesystem write, or local admin endpoint. Free-form prompts are data. Server-side routing maps only to explicitly registered, typed operations. Every effect goes through Realmdoor policy and produces a receipt, including provider/device effects and authority changes. Record durable intent before execution and a terminal or unknown-outcome receipt afterward. A policy denial or recorded no-op has a receipt without an effect. A malformed or unauthenticated request produces no work or device effect; record only bounded, redacted boundary audit as possible, with no cross-realm receipt disclosure.
- **PROPOSED / NOT_TESTED** — API replies are JSON with `Cache-Control: no-store`. Only static shell assets may enter the offline cache. Reject unknown JSON keys, duplicate JSON keys, oversized bodies, unsupported media types, malformed paths, and unlisted query keys. Protect the shell from cross-origin framing and external scripts. Treat returned text as data in the UI.

## Routes and payloads

**PROPOSED / NOT_TESTED** — All rows are under the v1 rules above. IDs in paths use `Id` or `OperationId` as named. Accepted requests can return a recorded replay response. Errors use `ApiError`.

| Method and route | Input | Success or recorded policy outcome |
| --- | --- | --- |
| `POST /v1/session` | `SessionBootstrapRequest` | `200 SessionResponse` and session cookie |
| `GET /v1/session` | — | `200 SessionResponse` |
| `GET /v1/nodes` | — | `200 NodeDiscoveryResponse` |
| `GET /v1/nodes/{node_id}/capabilities` | Optional `work_id` query field of type `Id` | `200 CapabilityHealthResponse` |
| `GET /v1/nodes/{node_id}/topology` | — | `200 ExecutionTopology` |
| `POST /v1/environment/probes` | `CapabilityProbeRequest` | `202 WorkStatus` for scoped discovery |
| `GET /v1/environment/manifests/{digest}` | — | `200 EnvironmentManifest` in scope |
| `GET /v1/environment/profile` | — | `200 FeatureProfile` |
| `GET /v1/environment/installs/{install_id}` | — | `200 InstallerProgress` |
| `GET /v1/environment/installs/{install_id}/plan` | — | `200 InstallerPlan` once produced |
| `POST /v1/work` | `WorkStartRequest` | `202 WorkStatus` |
| `GET /v1/work/{work_id}` | — | `200 WorkStatus` |
| `GET /v1/work/operations/{operation_id}` | — | `200 WorkStatus` for a recorded operation in scope |
| `POST /v1/work/{work_id}/stop` | `WorkStopRequest` | `202 WorkStatus` |
| `POST /v1/work/{work_id}/resume` | `WorkResumeRequest` | `202 WorkStatus` |
| `GET /v1/work/{work_id}/receipts` | Optional `cursor` query field of type `Id` | `200 ReceiptListResponse` |
| `GET /v1/work/{work_id}/receipts/{receipt_id}` | — | `200 ReceiptDetail` |
| `POST /v1/work/{work_id}/actions` | `PermissionActionRequest` | `200 PermissionActionStatus` for a durable denial or approval checkpoint |
| `POST /v1/work/{work_id}/checkpoints/{checkpoint_id}/decision` | `AskOwnerDecisionRequest` | `200 PermissionActionStatus` for a recorded decision |

**PROPOSED / NOT_TESTED** — HTTP errors include `400 invalid_request`, `401 unauthenticated`, `403 forbidden`, `404 not_found`, `409 conflict` or `outcome_unknown`, `413 invalid_request`, `415 invalid_request`, and `503 unavailable`. Return the same `404` for an absent object and one outside the caller's visible scope. A permitted caller accessing the status of its own admitted proposal sees its recorded denial and receipt through the typed status. Error payloads carry a stable code and safe optional correlation, with no stack traces, raw upstream commands, credentials, or filesystem data.

## Discovery and capability observations

- **PROPOSED / NOT_TESTED** — Discover the current node first from trusted local runtime configuration. A known but disconnected local node can remain in the list. Include other nodes only with recorded pairing and consent in this realm. Empty discovery means no visible known nodes. Distinguish a transport failure from that valid empty reply.
- **PROPOSED / NOT_TESTED** — Keep five axes independent. `discoverable` means visible to this realm, `reachable` means a connection probe succeeded, `healthy` means capability diagnostics passed, `permitted` means current scoped policy grants the capability, and `used` describes recorded use in the queried work. Display `installed`, `authenticated`, and `quota` independently, including `not_applicable` for those three axes where appropriate. An observed `unreachable`, `not_installed`, `unauthenticated`, `unhealthy`, `unavailable`, or `not_authorized` has a distinct label. Use `unknown` for missing or inconclusive evidence. With no work filter, `used` is `unknown`. Report `unused` only with authoritative coverage for the specified work.
- **PROPOSED / NOT_TESTED** — For each observation return the UTC observation time, its validity deadline and the runtime-computed age in milliseconds, or three nulls when nothing has been observed. Compute age at response time. A cached observation past its deadline is historical, even if its last result was healthy. The UI exposes its age, marks it stale, and cannot use it to enable effects. Recheck live policy at dispatch. Return opaque node IDs, platform labels, and safe observations. No upstream device addresses, raw capability inventories, keys, or lease secrets cross the browser boundary.

## Execution topology and capability probe

**PROPOSED / NOT_TESTED** — `ExecutionTopology` exposes the independently observed `T0`, `T1`, and `T2` tier capabilities for a node, the requested tier, the eligible selected tier if any, and the reason for any downgrade or missing route. The broker rechecks policy and effect scope when selecting a route. Tier readiness applies to the specific backend and scope attested by its receipt.

| State | Meaning and transition |
| --- | --- |
| `UNASSESSED` | Evidence is insufficient. A consented probe can identify support or leave the backend unassessed. |
| `UNAVAILABLE` | The backend is unsupported, excluded by policy, disconnected, or unavailable for this release. Reassess after a relevant change. |
| `NEEDS_CONSENT` | The proposed backend has a plan. Wait for approval of its exact digest before provisioning. |
| `PROVISIONING` | The approved backend is being provisioned with a durable operation and rollback checkpoint. |
| `VERIFYING` | Validate the host scope or backend's actual launch, health, and applicable isolation before use. |
| `READY` | Verification completed for the reported scope. Include a backend and evidence receipt. Recheck when health or authorization changes. |
| `FAILED` | Provisioning, operation, or verification failed. Record the failure and reconcile the state before retry or fallback. |

- T0 host execution supports an eligible offline read. T1 chooses one separately assessed VM backend. WSL2, Hyper-V, KVM/libvirt and Apple virtualization have distinct capability maps and limits. VT-x or AMD-V observation and `/dev/kvm` presence provide inputs for backend assessment. VM launch, access, isolation, and nested virtualization each need more evidence.
- V0 routes work through T0 and a verified T1 backend when eligible. T2 is a separate V1/Pro gate. An authenticated broker supplies private sessions/display. Meter cost and egress and prove per-tenant isolation and teardown. Public SSH and public VNC are prohibited.
- If the requested tier is unavailable, replan on an eligible lower tier only when the work's isolation requirements, original consent or renewed consent, and current policy permit it. If none is eligible, report a null selection and reason. An unknown effect outcome blocks dispatch that could duplicate it. The [transition diagram](../PLAN.md#pc-and-phone-topology) includes all fallback cases.
- `CapabilityProbeRequest` supplies the operation, node, and informed consent grant for discovery. The runtime verifies grant principal, realm, node, scope and validity before collecting data. `CapabilityProbe` reports OS, architecture, CPU count, RAM and data filesystem capacity, plus VM flags and KVM path presence where observed. Indicators distinguish `PRESENT`, `ABSENT` and `UNKNOWN`. Scope excludes personal files, credentials and browser profiles. Other software, hardware or adapter assessments require an explicitly scoped grant.

## Installer, manifest and profile

**PROPOSED / NOT_TESTED** — Installer progress is durable and follows `DISCOVER → PLAN → APPROVE → APPLY → VERIFY`. Each transition links the scoped work/operation and receipts. Denial or failure records the problem and closes dispatch. Reconcile the previous operation before any retry.

1. `DISCOVER` explains read scope, retention, privacy and expected duration, then obtains a scan grant. Record actual observations in an environment manifest.
2. `PLAN` binds an `InstallerPlan` to the base manifest digest and profile diff. Include the packages, source/license, expected hashes, download and disk costs, model budget, privileges, reboot impact, rollback and alternate T0 path. Compute `plan_digest` over the canonical payload with `plan_digest` omitted.
3. `APPROVE` binds an informed owner decision to the exact plan digest and bounded effect scope through the broker. A changed plan, scope or relevant observed state requires a fresh checkpoint. A profile selection grants no installer authority.
4. `APPLY` requires a linked approval receipt and live scoped authority. Verify hashes and any required publisher signatures, install only to authorized locations and record idempotent operation IDs and rollback checkpoints.
5. `VERIFY` independently measures installed/healthy/used, records provenance, drift, failures, and actual rollback state, and publishes the updated manifest. Effects remain forbidden when the approved scope has expired or been revoked.

**DIGEST ONLY** — `EnvironmentManifest` contains `schema_version`, `body`, and `digest`. Hash the UTF-8 canonical JSON of `{schema_version, body}` with SHA-256 and encode lowercase hexadecimal. Sort object keys lexicographically by UTF-16 code units at every depth, preserve array order, use JSON string escapes and scalar spelling, and omit whitespace between tokens. Use the schema's JSON types and safe integers. Observation timestamps are part of the preimage, so a fresh scan can produce a new digest even when inventory appears unchanged. `body` records the scan timestamp and consent, desired profile, actual probe, tier and model observations, package provenance, model budget, receipt links and drift version. The digest addresses content. A `signed` claim requires real signing keys, signer identity, signature verification and tamper tests. JS/Rust canonicalization parity remains a release gate.

**PROPOSED / NOT_TESTED** — `FeatureProfile` is the user's locally controlled desired state. An OFF or absent feature hard-denies dispatch and invalidates pending approval for that capability. Profile writes advance a revision against the expected prior revision and emit a `FeatureProfileDiff` with on/off values, using null for an absent selection. Emit each change once and check the diff against both revisions. Planner changes in scope, downloads, privileges and resource costs appear in the new plan. Changes with consequences require fresh approval. Keep recommendations and scanner drift independent of user choice.

## Local model adapters

**PROPOSED / NOT_TESTED** — Evaluate llama.cpp and Ollama separately for the selected model and target. Check RAM/VRAM, storage, CPU/GPU backend, thermal/battery context, quantization and context budget. Record the reason when no route can use the model. Download requires separate consent. The offline T0 read has no model dependency.

| State | Evidence |
| --- | --- |
| `NOT_AVAILABLE` | Adapter or runtime is absent or unavailable for use. |
| `INCOMPATIBLE` | The adapter is available, but the model or target fails compatibility or resource checks. |
| `NEEDS_DOWNLOAD` | Candidate is compatible and the required artifact is missing locally. |
| `READY` | Required artifacts and configuration are present and ready for a test on the target. |
| `TESTED` | The model started and a bounded inference sample completed, linked to a receipt with startup time, token count, and inference duration. |

An approved download and renewed checks can move `NEEDS_DOWNLOAD` to `READY`. A new model, backend, or resource change calls for reassessment and can remove readiness. `TESTED` applies to the measured configuration and observation time.

## Work lifecycle and receipts

- **PROPOSED / NOT_TESTED** — Start persists the prompt intent, caller-supplied `operation_id`, and runtime-assigned `work_id` before acknowledging. Status retains that ID as `start_operation_id` and records the most recent accepted client mutation as `last_operation_id`. Start produces a plan, which status exposes as `plan_ready` with route, effect boundary, and checkpoint. The browser shows the plan and calls resume with that plan's checkpoint, which equals `resume_checkpoint_id` in this state. Resume can also target a runtime-issued recovery checkpoint after stop or interruption. A plan acceptance records intent. A required ASKO decision is a separate gate. The runtime creates stable job IDs and distinct operation IDs for routed jobs, then drives state from execution and evidence.
- **PROPOSED / NOT_TESTED** — Stop persists the request and blocks new dispatch for that work before acknowledging. It reports `stopping` until in-flight jobs are reconciled. A confirmed stop or interruption can expose a new `resume_checkpoint_id`; absent that ID, resume is refused. A lost connection never means the runtime stopped. Reopen by work ID or look up a pending operation ID in scope. Use `interrupted` with an explicit problem and no resumable checkpoint when the effect outcome is unknown.
- **PROPOSED / NOT_TESTED** — All mutating work requests carry an `operation_id` (8–100 safe characters). Persist request fingerprints scoped to realm and principal, including method, route/target, and semantic payload, with a uniqueness constraint for each scoped ID. Check current authorization before replay. Identical duplicates return recorded operation state without dispatching again. A different fingerprint conflicts. A recorded effect intent with unreconciled outcome returns `outcome_unknown` on replay or attempted resume and blocks further effects that would repeat it, even under a new client operation ID. Stop, resume, approval decisions, and routed effects have their own correlation IDs. Keep the original effect operation ID through approval and keep the broker operation ID stable and unique on the destination across restart.
- **PROPOSED / NOT_TESTED** — Proof lists are work-scoped and ordered by the runtime's durable evidence sequence. Cursors are opaque and bound to the session scope and work, and a null next cursor ends the page. Detail adds source row provenance, decision and scope, validity, previous source link where visible, checkpoint and result digest. Job and receipt details include opaque capability, agent, and provider IDs where applicable. Persist the mapping between work/job/operation and source node, boot, sequence and hash. Where the upstream read receipt lacks `operation_id`, bind it through the authenticated broker response and durable correlation record, never a timestamp guess. An Alexandria import preserves provenance and cannot grant authority or synthesize a missing broker receipt.
- **PROPOSED / NOT_TESTED** — Completion requires at least one successful routed job, a durable accepted artifact, and correlated decision and result/read receipts. The inline artifact is bounded UTF-8 text, with SHA-256 over the exact decoded text bytes before display or export. Null validity means no finite deadline was recorded for the historical event. A `chain_verified` receipt means integrity was checked over the available source chain within its documented limits. An `unverified` or `invalid` receipt cannot serve as accepted proof. Keep app correlation and acceptance records distinguishable from broker evidence. Receipt-anchor, truncation, and canonicalization release blockers remain open.

## Permission-gated action and ASKO

- **PROPOSED / NOT_TESTED** — The v1 action discriminator reserves `release_work_lease` for a lease already held by the work's authenticated runtime principal. A browser supplies only its opaque non-secret reference. Submitting a proposal cannot release the lease. The broker records a safe denial, or denies dispatch pending an owner decision and returns `waiting_for_approval` with a checkpoint. A hard denial stays denied. Until a strict, typed broker path can enforce this action and receipt it, return `unavailable`.
- **PROPOSED / NOT_TESTED** — The checkpoint displays the exact bounded action, target, digest, and expiry. The broker binds it to the realm, audience/node, authenticated requesting principal, work and effect operation IDs, scoped authority/lease and canonical effect digest. The decision request carries its own operation ID, the original effect operation ID and the displayed digest. Approval requires the authenticated owner role for this realm plus fresh trusted local confirmation tied to that checkpoint. The runtime records the decision and decision ID in the receipt chain. An `approved` response indicates a recorded decision. A terminal effect state comes from a separate broker execution receipt.
- **PROPOSED / NOT_TESTED** — The runtime checks all bindings, current scope, revocation and lease validity again at dispatch and consumes the checkpoint atomically for one exact effect. Deny or expiry closes the gate. Stop invalidates pending approvals for the work before new dispatch. Refuse missing, mismatched, stale, already-consumed or cross-realm checkpoints and receipt the admissible refusal. Browser events, request JSON, and an owner role label alone convey no effect authority. Existing Realmdoor ASKO is scoped to specific shell effects; this v1 checkpoint requires a broker integration for its typed action.

## Paired phone approval

**PROPOSED / NOT_TESTED** — Enroll the phone through owner-mediated pairing with proof of possession of a distinct device credential. `PhonePrincipal` carries the scoped principal ID, realm, key reference, pairing time and state. Use the app broker over the user's private access path with a distinct authenticated phone session. A notification only signals a pending challenge. Pairing grants a scoped approval capability and the owner can revoke it upon loss and enroll a replacement with a new credential.

- The broker issues `PhoneApprovalChallenge` for an authenticated paired principal and exact effect. Bind it to the principal, `work_id`, effect `operation_id`, canonical `effect_digest`, `scope`, `realm_id`, `node_id`, `expires_at`, and a broker-generated unpredictable single-use nonce. The user sees the exact action and target before deciding.
- The authenticated phone submits `PhoneApprovalDecision` with its own idempotent decision operation ID, the exact challenge, and `approve` or `deny`. Match the stored challenge and device credential on every field. Verify principal, scope, expiry, connectivity, revocation and lease state. Consume the nonce with the durable decision. Reject mismatches, expired or consumed challenges and decisions from a different principal. Use one atomic broker gate for effect dispatch so a retry cannot repeat the action.
- Approval records a decision. Recheck live authority and dispatch state before the effect and require a separate effect receipt. Denial, disconnect, expiry, stop or revocation invalidates unused authority. Reconnection requires a fresh challenge. If the phone is unavailable, wait or deny, or replan a separate safe local operation under explicit owner consent. The offline T0 read requires no paired phone.

## First T0 CLI brick

**PROPOSED / TESTED** — `node app/runtime/t0.mjs probe --data <dir> [--operation-id <id>] [--profile <file>]` uses Node built-ins and works without providers or network calls. Invoking this exact local command requests the scoped read, recorded as `local_cli`. It emits `T0ProbeOutput` to stdout. The manifest's actual T0 readiness covers the local probe only. T1 and T2 remain unassessed, and local model assessment is deferred. The CLI has direct local OS authority. Product broker decisions require a separate integration.

- Give the process an owner-controlled data directory with a canonical existing parent. The CLI may create the data directory leaf. It records one `probe-<operation hash>.jsonl` per operation with a flushed `intent` before collecting observations and a flushed terminal `result` holding the work and manifest. IDs link both receipts to the output. No receipt data is changed by replay. Directory entries are synced on supported POSIX hosts. Journals are local evidence with no external anchor.
- A supplied profile selects the requested features. The built-in minimal profile enables only the probe. A disabled or absent probe feature produces a denied work record and no inventory. The work `output_digest` equals the manifest digest on completion. A failed or denied probe leaves the output digest null.
- Scope operation IDs to this data directory. Use an explicit ID across retries or let the CLI create a fresh ID. The CLI exclusively creates the journal to claim an ID. An exact retry with the same canonical profile returns the existing result, including its original observation timestamp. Reuse under a changed profile conflicts. If the claimed operation has an incomplete or invalid journal, return `outcome_unknown` and leave it intact.
- Exit `0` for completion, `3` for a recorded feature denial, and `1` for failure, conflict or unknown outcome. [T0 tests](../runtime/t0.test.mjs) exercise the actual command and receipt output.

## B2 local web shell

- **PROPOSED / HTTPS NOT_TESTED** — V0 local development accepts plain HTTP on literal `127.0.0.1` only. The launcher `node app/runtime/server.mjs <port> [--data <directory>]` binds to IPv4 loopback and prints the exact URL and a single-use bootstrap proof. Paste the proof into the shell within five minutes. The host-only `new4_session` cookie uses `HttpOnly`, `SameSite=Strict`, and `Path=/`. This loopback HTTP cookie omits `Secure`. The HTTPS contract above requires a Secure, host-prefixed cookie. An eight-hour session carries its own CSRF token and ends on server shutdown.
- **PROPOSED** — B2 serves session bootstrap and lookup, local node discovery, and work start, lookup, and receipt listing. POST bodies are limited to 32 KiB of UTF-8 JSON. The receipt list fits on a single page and returns a null cursor. Routes accept no query strings.
- **PROPOSED** — “Check what this computer can safely do” registers the bounded T0 read on task submission. Leading and trailing whitespace are ignored for routing. Other valid prompts are denied with an app receipt. The requested operation uses the same capability reader as the CLI. B2 journals the route and a request fingerprint, then records the exact accepted text and its SHA-256 digest. An identical operation ID and payload replay the recorded state in the same owner-controlled data directory. A changed payload conflicts. An incomplete read reports `interrupted` and blocks redispatch on replay.
- **PROPOSED** — B2 completion has an app authorization receipt and a result receipt. The wire summaries use `unverified` for this local evidence grade. Product broker verification and external receipt anchoring remain future work.

**TESTED** — Session and work handling through Node HTTP streams, contract payload shapes, denied prompts, request checks, receipt correlation and digest, and journal replay. **NOT_TESTED** — The workspace blocked the actual loopback bind. Real browser rendering and HTTPS remain unverified. [B2 tests](../runtime/server.test.mjs).
