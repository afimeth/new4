# New4 Environment

**Deep system. Simple product. Visible proof.**

New4 Environment turns the computers and phones you already own into one governed workspace for AI
agents. Each device runs a small local gateway (a *Realmdoor*). An agent can only act through that
gateway, every action that changes something needs an operation id, and every action leaves a receipt
in a hash-chained log that you can check yourself.

Your models stay yours: New4 does not see provider keys or subscriptions. It governs what agents may
do on your devices and keeps the evidence.

Status: **v0 in progress** (started 2026-11-21). What is listed under "Works today" was run and
verified; everything else is labelled as planned.

## Try it (one node, about two minutes)

Needs Node.js 22 or newer. Nothing is sent anywhere; the gateway listens on loopback only.

```sh
sh install/install.sh          # idempotent: safe to run again
~/.local/share/new4-environment/bin/new4-health
```

`new4-health` prints one line per fresh observation and ends with `RESULT PASS` or `RESULT FAIL`:
the gateway answers, an authorised command ran, its receipt was written, the receipt chain is
intact, and a wrong token is refused.

## Prove it on a clean machine

```sh
sh tests/acceptance/clean-node.sh    # needs docker; runs with networking disabled
```

A fresh container with only Node.js: install, install again (nothing changes), run an authorised
operation, kill the gateway without warning, start it again, check that the receipt chain continues,
check that a repeated operation id does not run twice, tamper with one receipt and check that the
verifier notices, and check that the token never appears in logs or state.

## Works today (TESTED 2026-11-21)

| Part | What it is | Evidence |
|---|---|---|
| `realmdoor/` | Per-node gateway: scoped tools, operation ids, hash-chained receipts | `tests/acceptance/clean-node.sh` passes |
| `install/install.sh` | Single entry, idempotent | same test, steps 1-2 |
| `health/` | `new4-health` and the receipt-chain verifier | same test, steps 3-6 |

## In the repo, not yet productised

| Part | State |
|---|---|
| `fabric/` | The router that joins several nodes of one realm. 0.5 takes the realm and the nodes only from config (the `new4ctl` nodes file) and refuses other realms and unknown nodes; proven in the two-realm lab (`tests/acceptance/realms.sh`). Not yet packaged by the installer. |
| `receipt-adapter/` | Verifies `realmdoor` receipt chains fail-closed and ingests them into `alexandria` `time.db` (`node --test receipt-adapter/test/` passes; not yet packaged by the installer). |

## Planned (not built)

Node scan (parts, relations, capabilities of a device), agent passport and check-in, multi-node acceptance test, phone dashboard.
See `docs/GLOSSARY.md` for what the names mean and `MANIFEST.json` for where every file came from.

## Rules this repo keeps

- `DECIDED ≠ PROPOSED ≠ TESTED`. A statement is never silently promoted from one to the next.
- No secrets, tokens, device addresses or personal data in the repo (`SECURITY.md`).
- Entry is permissive, exit is accountable: the aim is not to lock agents in, but to make sure
  nothing they do escapes the evidence chain.
