# receipt-adapter

`PROPOSED`, `TESTED`. Bridges Realmdoor's per-node `receipts.jsonl` hash chain into Alexandria's append-only `time.db`.

## Contract

1. **Verify before touching `time.db`**: runs `verifyLines()` from `realmdoor/src/chain.mjs` across all complete JSONL lines. Any malformed row, broken link, sequence gap, or hash mismatch throws `CHAIN_INVALID` before `time.db` is opened or written.
2. **Idempotent & causal**: each receipt maps deterministically to `rcpt:<realm>:<node_id>:<boot_id>:<seq>:<hash16>` with `kind: "IMPORT"`, `verification_state: "VERIFIED"`, and `causal_parents` pointing to the previous receipt's event id. Re-running on an unchanged log yields `duplicates > 0, ingested: 0`.
3. **Incremental cursor (`--state`)**: verifies `last_seq` and `last_hash` against the existing log before appending new tail rows; any history divergence fails closed (`CURSOR_MISMATCH`).
4. **No secrets at rest**: passes metadata summaries through `redact()` (`realmdoor/src/credentials.mjs`).

## Field mapping (`PROPOSED`)

| Realmdoor receipt | Alexandria `time.db` field |
|---|---|
| `realm`, `node_id`, `boot_id`, `seq`, `hash` | `event_id = rcpt:<realm>:<node_id>:<boot_id>:<seq>:<hash16>` |
| fixed | `temporal_phase = "IMPORT"`, `verification_state = "VERIFIED"` |
| `realm`, `node_id` | `source_id = "realmdoor:<realm>:<node_id>"` |
| `uri` (fallback gateway URI) | `surface_ref` |
| `boot_id` | `session_ref = "boot:<boot_id>"`, `workflow_epoch = "boot:<boot_id>"` |
| `operation_id` (fallback `hash`) | `correlation_id` |
| `at` | `event_time_utc`, `observed_at` |
| previous row event | `causal_parent` & `causal_links(relation='CAUSAL_PARENT')` |
| metadata subset (redacted) | `value` in `row_json` |

## Usage

```sh
node receipt-adapter/bin/receipt-adapter.mjs ingest \
  --log path/to/receipts.jsonl \
  --alexandria path/to/alexandria \
  --realm alpha \
  --state path/to/cursor.json

node --test receipt-adapter/test/
```
