# Decisions and their standing

Every decision carries one standing label, and labels are never silently promoted:
**DECIDED** = a product decision by the maintainers. **PROPOSED** = a working assumption awaiting a
decision. **SPECIFIED** = a choice made in a specification (`docs/specs/`). **TESTED** = run and observed
in this repository. **UNKNOWN** = intentionally open; never invented.

## Product

| # | Decision | Standing |
|---|---|---|
| P1 | New4 is a product for other people to install and operate on their own devices. | DECIDED |
| P2 | Canon: "Deep system. Simple product. Visible proof." | DECIDED |
| P3 | Promise: "Turn your own devices and AI models into one auditable execution environment, run from a single interface." | PROPOSED |
| P4 | First customer: a technical individual. Small teams second. | PROPOSED |
| P5 | First ten minutes: install → node discovery → model connection → one command → execution across two nodes → receipt. Proof = a real job, which node and model ran it, real output, receipt id. | PROPOSED |
| P6 | Vendor-agnostic, local-first, bring your own keys or sign-ins. | DECIDED |
| P7 | No central New4 service collects keys; a local adapter may store a credential. No "never sees any key" guarantee is made. | PROPOSED |
| P9 | Goal after the core: a ready-to-use app on n4u.tech for all platforms. | DECIDED |

## Architecture

| # | Decision | Standing |
|---|---|---|
| A1 | New4 Environment is a distributed architecture made of: Realmdoor (node gateway), Fabric (router), Orkestral (orchestration), Alexandria (state and evidence), Heimdall (authority gate), parts scan and identity tags. | DECIDED |
| A2 | One canonical repo plus commit-pinned references to earlier prototypes; corpus data stays out of the product repo. | DECIDED |
| A3 | Main implementation in Rust (cargo); Go and C where they fit; GPUI for the desktop interface. | DECIDED |
| A4 | A container lab: one managing environment on Fedora with four Debian nodes under it. | DECIDED |
| A5 | Existing repos are reused and completed; nothing is rewritten from zero without a reason. | DECIDED |
| A6 | Canonical Alexandria databases: time.db, consciousness.db, heartbeat.db. | DECIDED |
| A7 | time.db = event order and temporal validity; consciousness.db = world model and reality calibration; heartbeat.db = node liveness, health, leases. All three are real SQLite files in v0. Writers: clock/event → Alexandria; reconciler → context compiler; node monitor → Orkestral. | PROPOSED |
| A8 | Retrieval is treated as semantic area-of-interest streaming ("semantic render distance"). | DECIDED |
| A9 | MMO-RAG loads context by actor, role, relation and world state. | PROPOSED |
| A10 | An identity tag is an identification input for an object or capability; it is not the passport and grants no authority. Exact tag schema: UNKNOWN. | PROPOSED |
| A11 | Parts scan discovers parts, dependencies and capabilities; a brick is a bounded executable work unit. Not the same thing. | PROPOSED |
| A12 | The receipt writer is called `receipt-adapter` for now. Heimdall's authority and security contract: UNKNOWN. | PROPOSED |
| A13 | Installation: one briefing entry point plus a deterministic, idempotent installer. The agent plans, the installer applies, the receipt verifies. | PROPOSED |
| A14 | v0 platforms: Linux and Windows; Android as companion/experimental. Minimum two nodes; single-node install supported. | PROPOSED |
| A15 | Dashboard core = node cards, health, job start, receipt view. Remote control and media routing are showcase material. | PROPOSED |
| A16 | Licence: **AGPL-3.0-only**; LICENSE file at repo root. Contributor agreement (CLA/DCO): open. This public edition is a snapshot of the development repository. | DECIDED (licence) |
| A17 | RouteBet: choosing the execution route for an owner's intent as a bet. ODDS = probability of the scenario; STAKE = what is at risk if wrong; VALUE = utility gained if right; HOUSE = the machine side that manages its own resources and budget. | DECIDED |

## B3: per-node scoped credentials (docs/specs/B3-SPEC.md)

| # | Decision | Label |
|---|---|---|
| B3-1 | Credential (`cred_id`) is a separate record from principal, role, provider and lease. | PROPOSED |
| B3-2 | Every credential has audience = node_id, a realm and an expiry, all checked on every request. | PROPOSED |
| B3-3 | Rotate and revoke exist; a revoked credential does not come back after a restart. | PROPOSED |
| B3-4 | No URL query tokens, no static secret in an APK, no secret in receipts or logs, no bearer = root. | PROPOSED |
| B3-5 | A shell effect needs a scoped capability or a single-use owner approval (ASKO). | PROPOSED |
| B3-6 | Tests: least-privilege positive plus revoked, expired, wrong-realm, forged, replayed, revoked-after-restart; secret scan over history, APK, logs and fixtures; no real secrets in fixtures; live gateway unchanged. | PROPOSED |
| B3-7 | Credentials are ed25519 public keys stored on the node; no bearer-style capability tokens, no issuer private key on the node, no holder-proof tokens in v0. | SPECIFIED |
| B3-8 | Signature v2 binds audience and realm from the gateway's own config. | SPECIFIED |
| B3-9 | Restart replay is closed by a boot floor: stamps more than 5 s ahead, or below bootAt + 5 s, are refused. | SPECIFIED |
| B3-10 | The revocation log is append-only and hash-chained (verifyLines), wins over credentials.json, and fails closed when broken or truncated (revocations_head). | SPECIFIED |
| B3-11 | `credentials_strict` and `bearer_scope` in node.json; absent = legacy = today's behaviour. | SPECIFIED |
| B3-12 | Strict: the bearer is loopback-only and keeps every tool except the shell effects, which need an ASKO; `--call` writes the ASKO itself. | SPECIFIED |
| B3-13 | Peers and routers: `--stdio --as <cred_id>`; X-New4-Act-As only from loopback with the bearer, only for peer records, in both modes. | SPECIFIED |
| B3-14 | Shell capability is argv-exact or an anchored regex with metacharacters refused; an unconstrained shell capability cannot be issued. | SPECIFIED |
| B3-15 | Every authentication refusal is the same 401; a degraded store is one fixed 503; the reason goes only into the receipt. | SPECIFIED |
| B3-16 | `--init` writes strict for new installs; lab rooms use `install.sh --auth legacy` until peer credentials are wired into authorized_keys. | SPECIFIED |
| B3-17 | Default TTL 24 h, maximum 30 d; strict mode requires expires_at. | SPECIFIED |

## Tested

| # | Claim | Evidence |
|---|---|---|
| T1 | A clean node (container, networking disabled) installs from one command, proves an authorised operation with a receipt, survives a kill and restart with the chain intact, refuses a repeated operation id, and detects a tampered receipt. | `tests/acceptance/clean-node.sh`, 2026-11-21 |
| T2 | The fabric router takes its realm and nodes only from config (a `new4ctl` nodes file). In a lab with two separately installed realms (alpha: four workers, beta: one), the alpha router does scoped reads on its workers with receipts; refuses the beta realm, the beta node and malformed URIs (`wrong_realm`, `unknown_node`, `invalid_target_uri`) and a beta gateway listed under alpha (`peer_wrong_realm`); beta's token is refused by an alpha gateway; a reused operation id gives `id_conflict`; an unknown lease is refused; a stopped worker fails within a bound with one attempt per call. Every New4-side refusal leaves a clean, verifiable receipt. | `tests/acceptance/lab.sh` (includes `realms.sh`), 2026-11-21 |
| T3 | B3 credentials: least-privilege scoped use over signed v2 with cred_id/role/provider/auth in receipts; refusals for tools outside scope, revoked (also after restart and against a restored backup), expired, not-yet-valid, wrong audience/realm, cross-node replay, forged, replayed (nonce, stale, future, across a restart), query-string tokens, non-loopback bearer, act-as with revoked/expired/foreign/client records; tampered or truncated revocation log and corrupt store fail closed (503); shell only with an argv/regex capability or a single-use owner ask (10 parallel consumes, one winner); authorize() before forwarding (stub ssh never started); unconstrained shell not issuable; private keys never printed (0600, exclusive create); receipts and logs free of bearer, nonce, signature, PEM and raw command; 20 parallel issues/revokes lose nothing; legacy v1 trusted_clients unchanged. | `realmdoor/test/credentials.test.mjs`, `scan/secret-scan.test.sh`, `tests/acceptance/credentials.sh` (clean strict container + lab room1 over SSH with `--stdio --as`), 2026-11-21 |

### Hardening notes (2026-11-21)

After an adversarial review of B3, the following changes landed and are covered by the tests above:
replay and mid-body checks (post-body store re-resolution, stamp-age check, atomic nonce reservation);
cross-node and cross-principal isolation (target node binding enforced before SSH forwarding, receipts
isolated per principal); an explicit environment allowlist for child processes and no raw shell output at
rest; legacy v1 clients keep their clock-skew tolerance; credential writes refuse a damaged revocation
store and keep the checkpoint for recovery; and `receipt-adapter/` was added.
