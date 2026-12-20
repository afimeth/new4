#!/bin/sh
# Acceptance test on a clean node: a fresh container with only Node.js, no New4 files, no owner config.
# Proves: single entry (install.sh) -> gateway running -> authorised operation -> verifiable receipt
#         -> process restart -> state recovered and chain still intact -> tampering is detected.
# Usage: tests/acceptance/clean-node.sh        (needs docker; pulls node:22-slim once)
set -eu
HERE=$(cd "$(dirname "$0")/../.." && pwd)
exec docker run --rm --network none -v "$HERE":/src:ro node:22-slim sh -eu -c '
  P=/root/.local/share/new4-environment
  step() { printf "\n== %s\n" "$*"; }
  step "1. install from the single entry point"
  sh /src/install/install.sh --node cleannode --realm acceptance --no-service
  step "2. install again: must change nothing"
  S1=$(sha256sum $P/realmdoor/config/node.json $P/realmdoor/config/node.token | sha256sum)
  sh /src/install/install.sh --node cleannode --realm acceptance --no-service | grep -q "config: kept"
  S2=$(sha256sum $P/realmdoor/config/node.json $P/realmdoor/config/node.token | sha256sum)
  [ "$S1" = "$S2" ] && echo "PASS  second run kept config and token" || { echo "FAIL  installer is not idempotent"; exit 1; }
  step "3. start the gateway and prove it"
  $P/bin/new4-gate --serve 2>/tmp/gate1.log & PID=$!
  for i in 1 2 3 4 5 6 7 8 9 10; do $P/bin/new4-gate --call new4_node "{}" >/dev/null 2>&1 && break; sleep 0.5; done
  $P/bin/new4-health
  ROWS1=$(wc -l < $P/realmdoor/state/realmdoor/receipts.jsonl)
  step "4. kill the gateway (no clean shutdown), start it again, prove it again"
  kill -9 $PID; sleep 0.5
  $P/bin/new4-gate --call new4_node "{}" >/dev/null 2>&1 && { echo "FAIL  gateway still answers after kill"; exit 1; } || echo "PASS  gateway is down after kill"
  $P/bin/new4-gate --serve 2>/tmp/gate2.log & PID=$!
  for i in 1 2 3 4 5 6 7 8 9 10; do $P/bin/new4-gate --call new4_node "{}" >/dev/null 2>&1 && break; sleep 0.5; done
  $P/bin/new4-health
  ROWS2=$(wc -l < $P/realmdoor/state/realmdoor/receipts.jsonl)
  V=$(node $P/health/verify-receipts.mjs $P/realmdoor/state/realmdoor/receipts.jsonl)
  echo "$V" | grep -q "\"boots\":2" && [ "$ROWS2" -gt "$ROWS1" ] && echo "PASS  chain continues across the restart ($ROWS1 -> $ROWS2 rows, 2 boots)" || { echo "FAIL  chain did not continue across restart: $V"; exit 1; }
  step "5. replay protection: the same operation id must not run twice"
  NODE_ID=cleannode
  A=$($P/bin/new4-gate --call new4_shell_exec "{\"node_id\":\"$NODE_ID\",\"command\":\"date +%s%N\",\"operation_id\":\"replay-test-0001\"}")
  B=$($P/bin/new4-gate --call new4_shell_exec "{\"node_id\":\"$NODE_ID\",\"command\":\"date +%s%N\",\"operation_id\":\"replay-test-0001\"}" || true)
  N=$(grep -c "\"operation_id\":\"replay-test-0001\".*\"phase\":\"result\"\|\"phase\":\"result\".*\"operation_id\":\"replay-test-0001\"" $P/realmdoor/state/realmdoor/receipts.jsonl || true)
  [ "$N" = 1 ] && echo "PASS  repeated operation id produced one result receipt" || { echo "FAIL  operation ran $N times"; echo "$B" | head -5; exit 1; }
  echo "$B" | grep -q "\"replayed\": true" && echo "PASS  the repeat was answered from the replay store (replayed: true), not refused" || { echo "FAIL  the repeat was not a replay"; echo "$B" | head -5; exit 1; }
  step "6. tamper with one receipt: the verifier must notice"
  kill $PID; sleep 0.3
  cp $P/realmdoor/state/realmdoor/receipts.jsonl /tmp/r.jsonl
  sed -i "2s/\"ok\":true/\"ok\":false/" /tmp/r.jsonl
  node $P/health/verify-receipts.mjs /tmp/r.jsonl && { echo "FAIL  tampering was not detected"; exit 1; } || echo "PASS  tampering detected"
  step "7. no secret left the node"
  grep -rqF -f - /tmp/gate1.log /tmp/gate2.log $P/realmdoor/state < $P/realmdoor/config/node.token 2>/dev/null && { echo "FAIL  token found in logs or state"; exit 1; } || echo "PASS  token is not in logs or state"
  printf "\nACCEPTANCE PASS\n"
'
