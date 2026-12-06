#!/bin/sh
# New4 health: visible proof that this node works. Each line is a fresh observation, not a claim.
#   new4-health.sh <prefix>
# Exit 0 only if every check passes.
set -u
PREFIX=${1:?prefix}; GATE="$PREFIX/realmdoor"; G="$PREFIX/bin/new4-gate"; FAIL=0
ok() { printf 'PASS  %s\n' "$*"; }; no() { printf 'FAIL  %s\n' "$*"; FAIL=1; }
NODE=$("$G" --call new4_node '{}' 2>/dev/null) && echo "$NODE" | grep -q '"canonical_writer": *false' && ok "gateway answers on loopback as node $(echo "$NODE" | sed -n 's/.*"node_id": *"\([^"]*\)".*/\1/p' | head -1)" || no "gateway does not answer (is it running?)"
NAME=$(echo "$NODE" | sed -n 's/.*"node_id": *"\([^"]*\)".*/\1/p' | head -1)
OP="health-$(date -u +%Y%m%dT%H%M%S)-$$"
MARK="new4-proof-$OP"
OUT=$("$G" --call new4_shell_exec "{\"node_id\":\"$NAME\",\"command\":\"echo $MARK\",\"operation_id\":\"$OP\"}" 2>/dev/null)
echo "$OUT" | grep -q "$MARK" && ok "authorised command ran (operation $OP)" || no "authorised command did not run"
R="$GATE/state/realmdoor/receipts.jsonl"
grep -q "\"operation_id\":\"$OP\"" "$R" 2>/dev/null && ok "receipt written for that operation" || no "no receipt for that operation"
V=$(node "$PREFIX/health/verify-receipts.mjs" "$R" 2>/dev/null) && ok "receipt chain intact: $V" || no "receipt chain broken: $V"
CODE=$(node -e 'fetch("http://127.0.0.1:"+process.argv[1]+"/v1/call",{method:"POST",headers:{"Content-Type":"application/json","Authorization":"Bearer wrong"},body:"{\"name\":\"new4_node\",\"arguments\":{}}"}).then(r=>console.log(r.status)).catch(()=>console.log("down"))' "$(sed -n 's/.*"port": *\([0-9]*\).*/\1/p' "$GATE/config/node.json" | head -1)")
[ "$CODE" = 401 ] || [ "$CODE" = 403 ] && ok "a wrong token is refused (HTTP $CODE)" || no "a wrong token was not refused (got $CODE)"
[ "$FAIL" = 0 ] && echo "RESULT PASS" || echo "RESULT FAIL"
exit $FAIL
