#!/bin/sh
# Acceptance: two separately installed realms in the lab (needs the lab up: sh lab/up.sh).
# Naming in this file: the controller is the Fedora container (compose service "house"); workers are
# the Debian containers (compose services room1..room4 of realm alpha, beta1 of realm beta).
# Proves, with real commands and exit codes:
#   1. beta is a working realm of its own (positive control)
#   2. the fabric router configured for alpha reaches its workers and does scoped reads with receipts
#   3. calls carrying the beta realm or the beta node are refused (wrong_realm / unknown_node)
#   4. a nodes file that wrongly lists beta1 under alpha is refused by new4ctl and by the router
#   5. beta1's token is refused by an alpha worker's gateway; alpha's SSH key is refused by beta1
#   6. an operation_id reused with a different payload gives id_conflict and leaves an error receipt
#   7. an unknown lease is refused
#   8. an offline worker (container stopped) fails clearly within a bound, with no retry loop
# Every New4-side refusal leaves a receipt (router or gateway) whose chain verifies and which holds no
# host path or secret. Positive work through the router is read-only: the bearer token still grants
# broad execution, so effects wait for the credentials brick. Tokens are never printed; they only
# travel through a pipe from one container into another.
set -eu
LAB=$(cd "$(dirname "$0")/../../lab" && pwd)
. "$LAB/lib.sh"
P=/home/new4/.local/share/new4-environment
R=$P/realmdoor/state/realmdoor/receipts.jsonl
TOKEN=$P/realmdoor/config/node.token
RCPT=/var/lib/new4/router-receipts
check() { house node /opt/new4/realms-check.mjs "$@"; }
# Count receipt rows in a worker that contain a fixed string (grep -c prints 0 and exits 1 on none).
rows() { dc exec -T "$1" grep -c -F -- "$2" "$R" || true; }
# Verify a worker's chain on the controller with new4ctl; the copy lives only in the controller's /tmp.
verify_worker() { dc exec -T "$1" cat $R | house sh -c 'cat > /tmp/chain.jsonl && new4ctl verify /tmp/chain.jsonl'; }
# No host path, URI, address or secret-looking field in a receipt file on the controller or a worker.
clean_rows() { ! grep -E -q '/home/|/etc/|/root|/tmp/|/var/|token|secret|Bearer|BEGIN ' ; }

step "1. realm beta is installed separately and works on its own"
A_REALM=$(dc exec -T room1 sed -n 's/.*"realm": *"\([^"]*\)".*/\1/p' $P/realmdoor/config/node.json)
B_REALM=$(dc exec -T beta1 sed -n 's/.*"realm": *"\([^"]*\)".*/\1/p' $P/realmdoor/config/node.json)
[ "$A_REALM" = alpha ] && [ "$B_REALM" = beta ] && say "PASS  installed realms: worker room1 '$A_REALM', worker beta1 '$B_REALM'" || die "realms are '$A_REALM' / '$B_REALM'"
TA=$(dc exec -T room1 sha256sum $TOKEN | cut -c1-64); TB=$(dc exec -T beta1 sha256sum $TOKEN | cut -c1-64)
[ -n "$TA" ] && [ -n "$TB" ] && [ "$TA" != "$TB" ] && say "PASS  beta1 has its own token (differs from room1's; neither printed)" || die "tokens missing or equal"
HA=$(cut -d' ' -f2 "$RT/rooms/room1/ssh_host_ed25519_key.pub"); HB=$(cut -d' ' -f2 "$RT/rooms/beta1/ssh_host_ed25519_key.pub")
[ "$HA" != "$HB" ] && say "PASS  beta1 has its own SSH host key, pinned in the controller's known_hosts" || die "host keys equal"
house new4ctl mesh status --nodes "$NODES_BETA" || die "beta mesh status"
house new4ctl mesh prove --nodes "$NODES_BETA" || die "beta realm did not prove on its own"
say "PASS  realm beta proves on its own (new4ctl mesh prove, exit 0)"

step "2. router configured for realm alpha: reaches its workers, scoped reads with receipts"
F="realms-probe-$(date +%s).txt"
# Test setup outside New4: put a file in room3's work root so there is something to read.
dc exec -T -u new4 room3 sh -c "printf 'realms probe\n' > $P/realmdoor/work/$F"
OUT=$(check alpha-work "$F") && RC=0 || RC=$?
printf '%s\n' "$OUT" | grep -v '^RECEIPT '
[ "$RC" = 0 ] || die "alpha work through the router"
for W in room2 room3; do
  H=$(printf '%s\n' "$OUT" | sed -n "s/^RECEIPT $W //p")
  [ -n "$H" ] && [ "$(rows $W "\"hash\":\"$H\"")" = 1 ] && say "PASS  worker $W's own receipts.jsonl holds that read receipt exactly once (${H%"${H#????????????????}"})" || die "receipt not in $W's log"
  V=$(verify_worker $W) && say "PASS  worker $W chain verified by new4ctl on the controller: $V" || die "$W chain: $V"
done

step "3. calls carrying the beta realm or the beta node are refused by the alpha router"
BETA_ROWS1=$(dc exec -T beta1 sh -c "wc -l < $R")
house rm -f $RCPT-refusals.jsonl
check refusals $RCPT-refusals.jsonl || die "refusals"
BETA_ROWS2=$(dc exec -T beta1 sh -c "wc -l < $R")
[ "$BETA_ROWS1" = "$BETA_ROWS2" ] && say "PASS  beta1's receipt log did not change ($BETA_ROWS1 rows): nothing reached it" || die "beta1 log changed $BETA_ROWS1 -> $BETA_ROWS2"
V=$(house new4ctl verify $RCPT-refusals.jsonl) || die "router receipts: $V"
CODES=$(house sh -c "grep -o '\"phase\":\"refused\",\"operation\":\"[a-z0-9_]*\",\"node\":null,\"error\":\"[a-z_]*\"' $RCPT-refusals.jsonl | sed 's/.*\"error\":\"//; s/\"//' | tr '\n' ' '")
[ "$CODES" = "unknown_node unknown_node wrong_realm wrong_realm wrong_realm unknown_node invalid_target_uri " ] \
  && say "PASS  router receipts: one 'refused' row per refusal ($CODES), chain $V" || die "router refusal receipts: '$CODES'"
house cat $RCPT-refusals.jsonl | clean_rows && ! house grep -q -F -e beta1 -e 'new4://' $RCPT-refusals.jsonl \
  && say "PASS  router receipts carry codes only: no node name from the request, no URI, path or secret" || die "router receipts leak request data"

step "4. a nodes file that lists beta1 under realm alpha is refused"
rc=0; S=$(house new4ctl mesh status --nodes "$NODES_FOREIGN") || rc=$?
printf '%s\n' "$S"
[ "$rc" = 1 ] && printf '%s\n' "$S" | grep -q '^beta1 .*no: wrong_realm' && printf '%s\n' "$S" | grep -q '^room1 .* yes$' \
  && say "PASS  new4ctl mesh status: beta1 'no: wrong_realm', room1 yes, exit $rc" || die "new4ctl status on the foreign file (exit $rc)"
rc=0; S=$(house new4ctl mesh prove --nodes "$NODES_FOREIGN") || rc=$?
printf '%s\n' "$S" | grep -E 'beta1|RESULT|room1 +NODE'
[ "$rc" = 1 ] && printf '%s\n' "$S" | grep -q '^FAIL  beta1  gateway answers: wrong_realm' && printf '%s\n' "$S" | grep -q '^PASS  room1  NODE PROVEN' \
  && say "PASS  new4ctl mesh prove: beta1 not proven (wrong_realm), room1 proven, exit $rc" || die "new4ctl prove on the foreign file (exit $rc)"
house rm -f $RCPT-foreign.jsonl
OUT=$(check foreign $RCPT-foreign.jsonl) && RC=0 || RC=$?
printf '%s\n' "$OUT" | grep -v '^FOREIGN_OP '
[ "$RC" = 0 ] || die "router on the foreign file"
FOP=$(printf '%s\n' "$OUT" | sed -n 's/^FOREIGN_OP //p')
[ "$(rows beta1 "\"operation_id\":\"$FOP\"")" = 0 ] && say "PASS  beta1's log has no row for $FOP: the shell command never ran there" || die "$FOP reached beta1"
N=$(house grep -c -F '"node":"beta1","error":"peer_wrong_realm"' $RCPT-foreign.jsonl || true)
V=$(house new4ctl verify $RCPT-foreign.jsonl) && [ "$N" = 2 ] && house cat $RCPT-foreign.jsonl | clean_rows \
  && say "PASS  router receipts: 2 'refused' rows peer_wrong_realm for beta1, clean, chain $V" || die "foreign receipts ($N rows)"

step "5. beta1's token is refused by an alpha worker's gateway"
# The probe runs inside room1 against its own loopback gateway; the token arrives on stdin only.
PROBE='const t=require("fs").readFileSync(0,"utf8").trim();fetch("http://127.0.0.1:47847/v1/call",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer "+t},body:JSON.stringify({name:"new4_node",arguments:{}})}).then(async r=>{const b=await r.json().catch(()=>({}));console.log(r.status+" "+(b.error||b.data&&b.data.realm||"-"))}).catch(e=>console.log("down "+e.message))'
D1=$(rows room1 '"phase":"denied","operation":"http","ok":false,"error":"unauthorized"')
B=$(dc exec -T beta1 cat $TOKEN | dc exec -T room1 node -e "$PROBE")
D2=$(rows room1 '"phase":"denied","operation":"http","ok":false,"error":"unauthorized"')
[ "$B" = "401 unauthorized" ] && say "PASS  room1's gateway answered beta1's token with HTTP $B" || die "beta1 token at room1: '$B'"
[ "$D2" -eq $((D1 + 1)) ] && say "PASS  room1 wrote one 'denied' receipt (unauthorized) for it ($D1 -> $D2)" || die "denied receipts $D1 -> $D2"
LEAK=$(dc exec -T beta1 cat $TOKEN | dc exec -T room1 grep -c -F -f - $R || true)
[ "$LEAK" = 0 ] && dc exec -T room1 grep -F '"phase":"denied"' $R | clean_rows \
  && say "PASS  room1's log does not contain beta1's token (checked by piping it into grep, never printed); denied rows are clean" || die "token or path in room1's log"
A=$(dc exec -T room1 cat $TOKEN | dc exec -T room1 node -e "$PROBE")
[ "$A" = "200 alpha" ] && say "PASS  control: room1's own token through the same probe gets HTTP $A" || die "control probe: '$A'"
E=$(house sh -c 'ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/new4/ssh/known_hosts \
  -o IdentitiesOnly=yes -o IdentityAgent=none -o ConnectTimeout=8 -o LogLevel=ERROR -i /etc/new4/ssh/id_ed25519 -l new4 beta1 true 2>&1 | tail -1')
case "$E" in *"Permission denied"*) say "PASS  alpha's SSH client key is refused by beta1's sshd ($E)";; *) die "alpha key on beta1: $E";; esac

step "6. operation_id reused with a different payload: id_conflict and an error receipt"
E1=$(rows room1 '"phase":"error","operation":"new4_process_stop","ok":false,"error":"id_conflict"')
OUT=$(check conflict) && RC=0 || RC=$?
printf '%s\n' "$OUT" | grep -v '^CONFLICT_OP '
[ "$RC" = 0 ] || die "id_conflict through the router"
COP=$(printf '%s\n' "$OUT" | sed -n 's/^CONFLICT_OP //p')
E2=$(rows room1 '"phase":"error","operation":"new4_process_stop","ok":false,"error":"id_conflict"')
I=$(rows room1 "\"phase\":\"intent\",\"operation\":\"new4_process_stop\",\"operation_id\":\"$COP\"")
RS=$(rows room1 "\"phase\":\"result\",\"operation\":\"new4_process_stop\",\"operation_id\":\"$COP\"")
[ "$E2" -eq $((E1 + 1)) ] && say "PASS  room1 wrote one error receipt with error id_conflict ($E1 -> $E2)" || die "id_conflict error receipts $E1 -> $E2"
[ "$I" = 1 ] && [ "$RS" = 1 ] && say "PASS  $COP has 1 intent and 1 result row: the conflicting payload never ran" || die "$COP: $I intents, $RS results"
dc exec -T room1 grep -F '"error":"id_conflict"' $R | clean_rows && say "PASS  the id_conflict receipt holds no host path or secret" || die "id_conflict receipt not clean"
verify_worker room1 >/dev/null && say "PASS  room1 chain still verifies after the conflict" || die "room1 chain after conflict"

step "7. an unknown lease is refused"
L1=$(rows room1 '"error":"lease_denied"'); X1=$(rows room1 '"error":"input_disabled"')
OUT=$(check lease) && RC=0 || RC=$?
printf '%s\n' "$OUT" | grep -v '^LEASE_ID '
[ "$RC" = 0 ] || die "lease refusal"
LID=$(printf '%s\n' "$OUT" | sed -n 's/^LEASE_ID //p')
L2=$(rows room1 '"error":"lease_denied"'); X2=$(rows room1 '"error":"input_disabled"')
[ $((L2 + X2)) -eq $((L1 + X1 + 2)) ] && [ "$L2" -gt "$L1" ] && [ "$(rows room1 "$LID")" = 0 ] \
  && say "PASS  room1 wrote one error receipt per refusal (lease_denied $L1 -> $L2, input_disabled $X1 -> $X2); the lease id is in none of them" || die "lease receipts"
say "INFO  expired leases and leases of another principal are refused in realmdoor/test (lab surfaces have input disabled)"

step "8. offline worker: room4's container stopped"
dc stop -t 5 room4 >/dev/null
[ "$(docker inspect -f '{{.State.Running}}' "$(dc ps -a -q room4)")" = false ] && say "PASS  room4 container is stopped" || die "room4 still running"
house rm -f $RCPT-offline.jsonl
house sh -c "node /opt/new4/realms-check.mjs offline room4 $RCPT-offline.jsonl 2>/var/lib/new4/offline-router.log" || { house tail -5 /var/lib/new4/offline-router.log; die "offline handling"; }
N=$(house grep -c -F '"node":"room4","error":"peer_unavailable"' $RCPT-offline.jsonl || true)
V=$(house new4ctl verify $RCPT-offline.jsonl) && [ "$N" = 2 ] && house cat $RCPT-offline.jsonl | clean_rows \
  && say "PASS  router receipts: 2 'refused' rows peer_unavailable for room4 (one per call), clean, chain $V" || die "offline receipts ($N rows)"
T0=$(date +%s); rc=0; S=$(house new4ctl mesh status --nodes "$NODES") || rc=$?; T1=$(date +%s)
printf '%s\n' "$S" | grep -E '^room4|reachable'
[ "$rc" = 1 ] && printf '%s\n' "$S" | grep -q '^room4 .*no: ' && [ $((T1 - T0)) -le 25 ] \
  && say "PASS  new4ctl mesh status reports room4 unreachable and exits $rc in $((T1 - T0)) s" || die "new4ctl status with room4 down (exit $rc, $((T1 - T0)) s)"
dc start room4 >/dev/null
wait_mesh 90 || die "room4 did not come back"
say "PASS  room4 started again; both realms answer"
