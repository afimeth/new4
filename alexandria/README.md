# alexandria (brick B4)

The three canonical Alexandria databases. The names are fixed by the owner and must not be renamed to a generic memory.db.

| file | purpose |
|---|---|
| `time.db` | append-only temporal history: events, registrations, causal links, supersession chains |
| `heartbeat.db` | node liveness beats, with lease_epoch and boot_id ordering, and a PASS/STALE liveness view |
| `consciousness.db` | bounded CURRENT candidates (CANDIDATE / UNKNOWN / VERIFIED), retained contradictions and conflicts, not history |

## Provenance

Schemas start from an earlier internal prototype (`temporal/` (`sqlite.sql`, `README.md`, `events.jsonl` record format, `projection.json`). Only the schema was read and reused. No corpus data is imported. Each migration cites this at the top and labels every column group OWNER_REPO (from the owner's sqlite.sql), PROPOSED (requested by the architect) or PROPOSED (added by this brick).

## Layout

- `migrations/<db>/001_init.sql` numbered migrations; `schema_version` and `db_name` live in each DB's `metadata` table.
- `src/` library (`db.mjs`, `time.mjs`, `heartbeat.mjs`, `consciousness.mjs`), Node 22.13+ with built-in `node:sqlite`, no dependencies.
- `bin/alexandria.mjs` CLI. `test/` tests (`node --test alexandria/test/`).

Every DB opens in WAL mode, with foreign keys on and a 10 s busy timeout. Files (and `-wal`/`-shm`) are 0600, the state directory 0700.

## CLI

```
alexandria.mjs init <dir>            create and migrate all three DBs
alexandria.mjs migrate <dir>         apply pending migrations (idempotent)
alexandria.mjs event      --dir D --source S [--id ..] [--kind ..] [--observed-at ..] [--supersedes ID] [--parent ID] [--value JSON] ...
alexandria.mjs beat       --dir D --node N --boot B --epoch E --source-clock C [--ttl-ms 30000] [--capability JSON]
alexandria.mjs candidate  --dir D --id H --entity E --relation R --basis TEXT [--value JSON] [--evidence a,b]
alexandria.mjs candidate  --dir D --contradict REF --on H
alexandria.mjs verify     --dir D --id H --verifier WHO --evidence REF
alexandria.mjs liveness   --dir D [--node N]
alexandria.mjs query-time <from> <to> --dir D
```

Refusals print `{"error":CODE,"message":..}` on stderr and exit 1.

## Rules enforced inside SQLite (not only in the library)

- time.db: UPDATE, DELETE and INSERT OR REPLACE refused by triggers on events, registrations, causal_links. A supersession is a new row whose `supersedes` names the old one; one successor per row (a chain, not a fork). Late-clock flag is the view `events_flagged`: `observed_at` more than max(1000 ms, own `clock_uncertainty_ms`) after `recorded_at_utc` is `FUTURE_OBSERVATION`. The row is kept and flagged, not rejected.
- heartbeat.db: a beat with a lower `lease_epoch` than the node's latest, or a known older `boot_id` after a newer one, is refused. A new `boot_id` becomes the latest boot. The `liveness` view marks the latest beat STALE once now is past `freshness_deadline`.
- consciousness.db: candidates enter as CANDIDATE or UNKNOWN. VERIFIED needs a non-empty verifier and an `evidence_ref` that is recorded as SUPPORTS evidence for that hypothesis. Same `state_key` with a different value and an overlapping temporal scope keeps both rows, records a contradiction and lists the key in `conflicts`. Contradicting evidence is added beside support, never over it. Candidate content is immutable and never deleted. Active candidates are capped (`max_candidates`, default 1000).

## Limits

- No writer authentication or authorisation: any local process that can open the files can write, and can also DROP triggers or edit the helper tables (`nodes`, `boots`). 0600 is the only access control. Needs the credentials brick.
- `source_id` and `verified_by` are claims by the writer, not authenticated identities.
- Clock skew is checked against the recording host's clock only; no multi-host clock calibration.
- No retention or compaction for `beats` (append-only) and no way yet to retire or resolve a conflict.
- VERIFIED is terminal in this version.
