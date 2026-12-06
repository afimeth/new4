# New4 Environment Glossary

Standing labels are defined in `docs/DECISIONS.md`: DECIDED, PROPOSED, SPECIFIED, TESTED, UNKNOWN.

| Term | Meaning | Standing |
|---|---|---|
| **New4 Environment** | Distributed execution environment spanning user devices and AI models: Realmdoor, Fabric, Orkestral, Alexandria, Heimdall, parts scan, identity tags. | DECIDED |
| **Owner** | Abstract root-authority role of whoever installs and operates New4 Environment — never hardcoded to one individual. | DECIDED |
| **Realm** | Trust and namespace boundary (`new4://<realm>/<node>/...`). Routers and credentials enforce realm equality and refuse foreign realms (`wrong_realm`, `peer_wrong_realm`). | SPECIFIED / TESTED |
| **Realmdoor** | Per-device local capability gateway (`realmdoor/src/realmdoor.mjs`). Not a canonical writer; enforces scopes, leases, operation ids, and writes hash-chained receipts. | DECIDED / TESTED |
| **Fabric** | Config-driven router (`fabric/src/fabric-router.mjs`) joining nodes within a single realm over authenticated transports (`new4ctl` nodes config or `router.json`). | PROPOSED / TESTED |
| **House and four rooms** | Container acceptance topology (`lab/`): one Fedora controller ("house") managing four Debian worker nodes ("rooms") in realm `alpha`, plus a foreign realm `beta`. | DECIDED topology, PROPOSED lab name / TESTED |
| **new4ctl** | Rust CLI (`crates/new4ctl/`) for receipt-chain verification, nodes configuration, and mesh status/transport probes. | DECIDED (Rust) / TESTED |
| **Receipt** | Metadata-only hash-chained JSONL record written by Realmdoor (`state/realmdoor/receipts.jsonl`), verified by `verify-receipts.mjs` and `new4ctl verify`. | DECIDED (no fsync on `read`) / TESTED |
| **receipt-adapter** | Bridge (`receipt-adapter/`) verifying Realmdoor receipt chains fail-closed and importing them as `IMPORT` events into Alexandria `time.db`. | PROPOSED name, PROPOSED impl / TESTED |
| **Alexandria** | Canonical three-database state layer (`alexandria/`): `time.db`, `heartbeat.db`, `consciousness.db`. Corpus data stays outside the product repo. | DECIDED DB names / TESTED |
| **time.db** | Append-only temporal event log with registrations, `CAUSAL_PARENT`/`SUPERSEDES` links, and clock-skew flagging (`FUTURE_OBSERVATION`). | DECIDED / TESTED |
| **heartbeat.db** | Node liveness store tracking `boot_id`, monotonic `lease_epoch`, and `PASS`/`STALE` freshness views. | DECIDED / TESTED |
| **consciousness.db** | Bounded current-state candidate store (`CANDIDATE`, `UNKNOWN`, `VERIFIED`) preserving contradictions without overwriting history. | DECIDED / TESTED |
| **Credential (`cred_id`)** | Separate record (`realmdoor/src/credentials.mjs`, B3) with Ed25519 public key (for `client`) or SSH `--stdio --as` identity (for `peer`), bound to `audience`, `realm`, `nodes`, `tools`, and `expires_at`. | PROPOSED + SPECIFIED / TESTED |
| **ASKO** | Single-use owner approval (`state/realmdoor/asko/<op>.json`) approving one exact shell effect (`new4_shell_exec` or `new4_process_start`) via atomic rename claim. | PROPOSED / TESTED |
| **Revocation log (`revoked.jsonl`)** | Hash-chained append-only revocation ledger that overrides `credentials.json` (and restored backups) and fails closed (`503`) if broken or truncated. | SPECIFIED / TESTED |
| **RouteBet** | Route-selection model: `ODDS` (scenario probability), `STAKE` (risk if wrong), `VALUE` (utility if right), `HOUSE` (machine side managing budget/resources). | DECIDED |
| **Parts scan / Brick** | Parts scan discovers parts, dependencies, and capabilities; a brick is a bounded executable work unit. | PROPOSED / `scan/` secret scanner TESTED |
| **Identity tag** | Identification input for an object or capability; carries no passport/authority. Exact tag schema: UNKNOWN. | DECIDED term, PROPOSED scope / UNKNOWN schema |
| **Heimdall / OSAL passport** | Planned security/authority gate and agent passport (`passport/`). Contract: UNKNOWN. | DECIDED names / UNKNOWN |
| **MMO-RAG / D-RAG** | Semantic area-of-interest / render-distance retrieval loading context by actor, role, relation, and world state. | DECIDED / PROPOSED |
