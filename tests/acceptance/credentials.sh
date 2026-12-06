#!/bin/sh
# Acceptance for B3 (per-node scoped credentials). Two parts:
#   A. a clean strict node in a container with networking disabled (clean-node.sh style): install strict, issue a
#      least-privilege credential, scoped use, shell refused, revoke, kill -9 + restart and still refused, rotation
#      windows, forged / expired / wrong-realm key files refused, --cred verify, no secret in logs, state or clients/.
#   B. the house-and-rooms lab, when it is up (lab.sh calls this step while the lab runs): a peer credential issued
#      on room1 and used from the house over SSH with `new4-gate --stdio --as <cred_id>`: scoped use, refusal outside
#      the scope, revoke, denial after a gateway restart, rotation (grace 0 and a grace window).
# Tokens and keys are never printed; they only travel through files or pipes.
#   tests/acceptance/credentials.sh [--no-lab]
set -eu
HERE=$(cd "$(dirname "$0")/../.." && pwd)
NOLAB=0; [ "${1:-}" = "--no-lab" ] && NOLAB=1

printf '\n######## B3 part A: clean strict node (container, --network none)\n'
docker run --rm --network none -v "$HERE":/src:ro node:22-slim sh -eu -c '
  P=/root/.local/share/new4-environment; GATE=$P/realmdoor; G=$P/bin/new4-gate; R=$GATE/state/realmdoor/receipts.jsonl
  SC=$GATE/src/signed-client.mjs
  step() { printf "\n== %s\n" "$*"; }
  pass() { printf "PASS  %s\n" "$*"; }
  die() { printf "FAIL  %s\n" "$*"; exit 1; }
  cid() { sed -n "s/.*\"cred_id\": *\"\(c_[a-z2-7]*\)\".*/\1/p" | head -1; }
  kf() { sed -n "s/.*\"key_file\": *\"\([^\"]*\)\".*/\1/p" | head -1; }
  # signed KEYFILE TOOL JSON: v2 signed call through the product client; prints "<exit> <body>"
  signed() { o=$(NEW4_SIGNING_KEY_FILE=$1 node $SC "" "$2" "$3" 2>&1) && echo "0 $o" || echo "1 $o"; }
  denied() { grep -c "\"phase\":\"denied\".*\"reason\":\"$1\"" $R || true; }
  step "1. install: strict by default"
  sh /src/install/install.sh --node credsnode --realm alpha --no-service | tee /tmp/install.txt | grep -q "^auth: strict$" || die "install did not report auth: strict"
  grep -q "\"credentials_strict\":true" $GATE/config/node.json && grep -q "\"bearer_scope\":\"loopback\"" $GATE/config/node.json && pass "node.json: credentials_strict true, bearer_scope loopback" || die "check failed: node.json: credentials_strict true, bearer_scope loopback"
  for d in config clients state state/realmdoor state/realmdoor/asko; do [ "$(stat -c %a $GATE/$d)" = 700 ] || die "$d is not 0700"; done; pass "config, clients, state, asko are 0700"
  sh /src/install/install.sh --node credsnode --realm alpha --auth legacy --no-service | grep -q "^auth: kept (strict)$" && pass "re-install with --auth legacy keeps the strict config and says so" || die "check failed: re-install with --auth legacy keeps the strict config and sa"
  $G --serve 2>/tmp/gate1.log & PID=$!
  for i in 1 2 3 4 5 6 7 8 9 10; do $G --call new4_node "{}" >/dev/null 2>&1 && break; sleep 0.5; done
  $G --call new4_node "{}" >/dev/null || die "gateway not up"

  step "2. issue a least-privilege credential (new4_node_status only)"
  $G --cred issue --principal agent:acceptance --role operator --provider test --tools new4_node_status --ttl 1h > /tmp/issue1.json
  grep -q "BEGIN\|PRIVATE" /tmp/issue1.json && die "issue printed key material"
  C1=$(cid < /tmp/issue1.json); K1=$(kf < /tmp/issue1.json)
  [ -n "$C1" ] && [ "$(stat -c %a "$K1")" = 600 ] && [ "$(stat -c %a "$K1.json")" = 600 ] && pass "issued $C1; key file and sidecar are 0600; no key printed" || die "check failed: issued C1; key file and sidecar are 0600; no key printed"
  sleep 5  # boot floor: a signed stamp must be at least 5 s after the gateway start
  OK=""; for i in 1 2 3 4 5; do S=$(signed $K1 new4_node_status "{\"node_id\":\"credsnode\"}"); case "$S" in "0 "*) OK=1; break;; esac; sleep 1; done
  [ -n "$OK" ] && pass "signed v2 new4_node_status: OK" || die "scoped call failed: $S"
  grep "\"operation\":\"new4_node_status\"" $R | tail -1 | grep -q "\"cred_id\":\"$C1\",\"role\":\"operator\",\"provider\":\"test\",\"auth\":\"cred\"" && pass "receipt carries cred_id, role, provider, auth:cred" || die "check failed: receipt carries cred_id, role, provider, auth:cred"
  S=$(signed $K1 new4_file_read "{\"node_id\":\"credsnode\",\"uri\":\"new4://alpha/credsnode/file/work/x\"}"); echo "$S" | grep -q "\"status\":403,\"error\":\"capability_denied\"" && pass "outside its scope: 403 capability_denied" || die "scope: $S"

  step "3. shell: refused without a capability or an owner ask"
  S=$(signed $K1 new4_shell_exec "{\"node_id\":\"credsnode\",\"command\":\"id\",\"operation_id\":\"accept-shell-01\"}"); echo "$S" | grep -q capability_denied && pass "signed credential without the tool: capability_denied" || die "check failed: signed credential without the tool: capability_denied"
  B=$(node -e "const t=require(\"fs\").readFileSync(0,\"utf8\").trim();fetch(\"http://127.0.0.1:47847/v1/call\",{method:\"POST\",headers:{\"Content-Type\":\"application/json\",Authorization:\"Bearer \"+t},body:JSON.stringify({name:\"new4_shell_exec\",arguments:{node_id:\"credsnode\",command:\"id\",operation_id:\"accept-shell-02\"}})}).then(async r=>console.log(r.status+\" \"+(await r.json()).error))" < $GATE/config/node.token)
  [ "$B" = "403 shell_denied" ] && pass "the loopback bearer itself has no shell: $B" || die "bearer shell: $B"
  O=$($G --call new4_shell_exec "{\"node_id\":\"credsnode\",\"command\":\"echo owner-ask-ok\",\"operation_id\":\"accept-shell-03\"}")
  echo "$O" | grep -q owner-ask-ok && grep "accept-shell-03" $R | grep -q "\"auth\":\"asko\"" && pass "--call writes a single-use owner ask: the command ran, receipt auth:asko" || die "check failed: --call writes a single-use owner ask: the command ran, recei"

  step "4. revoke; kill -9 and restart; still refused"
  $G --cred revoke $C1 | grep -q "\"revoked\": true" || die "revoke"
  S=$(signed $K1 new4_node_status "{\"node_id\":\"credsnode\"}"); echo "$S" | grep -q "\"status\":401,\"error\":\"unauthorized\"" && pass "revoked: 401 unauthorized at once" || die "after revoke: $S"
  kill -9 $PID; sleep 0.5
  $G --serve 2>/tmp/gate2.log & PID=$!
  for i in 1 2 3 4 5 6 7 8 9 10; do $G --call new4_node "{}" >/dev/null 2>&1 && break; sleep 0.5; done
  sleep 6; D1=$(denied revoked)
  S=$(signed $K1 new4_node_status "{\"node_id\":\"credsnode\"}"); D2=$(denied revoked)
  echo "$S" | grep -q "\"status\":401" && [ "$D2" -gt "$D1" ] && pass "after kill -9 and restart: still 401, receipt reason revoked ($D1 -> $D2)" || die "revoked after restart: $S"

  step "5. rotation windows"
  C2=$($G --cred issue --principal agent:rot --tools new4_node_status --ttl 1h | tee /tmp/i2.json | cid); K2=$(kf < /tmp/i2.json)
  $G --cred rotate $C2 --grace 3 > /tmp/r3.json; C3=$(cid < /tmp/r3.json); K3=$(kf < /tmp/r3.json)
  S2=$(signed $K2 new4_node_status "{\"node_id\":\"credsnode\"}"); S3=$(signed $K3 new4_node_status "{\"node_id\":\"credsnode\"}")
  case "$S2$S3" in "0 "*"0 "*) pass "grace window: old $C2 and new $C3 both work";; *) die "grace: $S2 / $S3";; esac
  sleep 4
  case "$(signed $K2 new4_node_status "{\"node_id\":\"credsnode\"}")" in "1 "*401*) pass "after the grace window the old credential gets 401";; *) die "old key still works";; esac
  case "$(signed $K3 new4_node_status "{\"node_id\":\"credsnode\"}")" in "0 "*) pass "the new credential still works";; *) die "new key";; esac
  $G --cred rotate $C3 --grace 0 > /tmp/r4.json; K4=$(kf < /tmp/r4.json)
  case "$(signed $K3 new4_node_status "{\"node_id\":\"credsnode\"}")$(signed $K4 new4_node_status "{\"node_id\":\"credsnode\"}")" in "1 "*401*"0 "*) pass "rotate --grace 0: old refused at once, new works";; *) die "grace 0";; esac
  $G --cred rotate $(cid < /tmp/r4.json) --tools new4_node_status,new4_shell_exec | grep -q cannot_widen && pass "rotation cannot widen the scope" || die "check failed: rotation cannot widen the scope"

  step "6. forged, expired and wrong-realm key files are refused"
  C5=$($G --cred issue --principal agent:f --tools new4_node_status --ttl 1h | cid)
  node -e "const c=require(\"crypto\"),fs=require(\"fs\");fs.writeFileSync(\"/tmp/forged.key\",c.generateKeyPairSync(\"ed25519\").privateKey.export({type:\"pkcs8\",format:\"pem\"}),{mode:0o600});fs.writeFileSync(\"/tmp/forged.key.json\",JSON.stringify({cred_id:process.argv[1],audience:\"credsnode\",realm:\"alpha\",base:\"http://127.0.0.1:47847\"}))" $C5
  case "$(signed /tmp/forged.key new4_node_status "{\"node_id\":\"credsnode\"}")" in "1 "*401*) pass "forged key claiming $C5: 401";; *) die "forged accepted";; esac
  K6=$($G --cred issue --principal agent:e --tools new4_node_status --ttl 2s | kf); sleep 3
  case "$(signed $K6 new4_node_status "{\"node_id\":\"credsnode\"}")" in "1 "*401*) pass "expired key file: 401";; *) die "expired accepted";; esac
  $G --cred issue --principal agent:w --tools new4_node_status --ttl 1h > /tmp/i7.json; C7=$(cid < /tmp/i7.json); K7=$(kf < /tmp/i7.json)
  node -e "const fs=require(\"fs\"),f=process.argv[1],d=JSON.parse(fs.readFileSync(f));d.credentials[process.argv[2]].realm=\"beta\";fs.writeFileSync(f,JSON.stringify(d))" $GATE/config/credentials.json $C7
  case "$(signed $K7 new4_node_status "{\"node_id\":\"credsnode\"}")" in "1 "*401*) grep -q "\"reason\":\"wrong_realm\",\"cred_id\":\"$C7\"" $R && pass "wrong-realm record: 401, receipt reason wrong_realm";; *) die "wrong realm accepted";; esac

  step "7. stores verify; no secret in logs, state or clients/"
  $G --cred verify | grep -q "\"ok\": true" && pass "--cred verify: revocation chain and credentials.json are intact" || die "check failed: --cred verify: revocation chain and credentials.json are int"
  node $P/health/verify-receipts.mjs $R >/dev/null && pass "receipt chain verifies" || die "check failed: receipt chain verifies"
  grep -rqF -f - /tmp/gate1.log /tmp/gate2.log $GATE/state $GATE/clients < $GATE/config/node.token && die "token found in logs, state or clients/" || pass "token is not in logs, state or clients/ (matched by value on stdin)"
  for k in $GATE/clients/*.key; do sed -n 2p "$k"; done > /tmp/keybodies
  grep -rqF -f /tmp/keybodies /tmp/gate1.log /tmp/gate2.log $GATE/state $GATE/config && die "a private key reached logs, state or config" || pass "no client private key in logs, state or config"
  sh /src/scan/secret-scan.sh --allow /dev/null --logs $GATE/state --logs /tmp/gate1.log --logs /tmp/gate2.log --values-from $GATE >/tmp/scan.txt 2>&1 && pass "secret-scan over state and logs with live values: clean" || { cut -d" " -f1,2 /tmp/scan.txt; die "secret scan"; }
  kill $PID
  printf "\nCREDENTIALS PART A PASS\n"
'

[ "$NOLAB" = 1 ] && { echo "B3 part B: skipped (--no-lab)"; echo "CREDENTIALS ACCEPTANCE PASS"; exit 0; }
LAB="$HERE/lab"
. "$LAB/lib.sh"
if [ -z "$(dc ps -q house 2>/dev/null)" ]; then echo "B3 part B: lab is not up, skipped (run through tests/acceptance/lab.sh)"; echo "CREDENTIALS ACCEPTANCE PASS"; exit 0; fi

printf '\n######## B3 part B: lab room1, peer credential over SSH with --stdio --as\n'
P=/home/new4/.local/share/new4-environment
G=$P/bin/new4-gate
R=$P/realmdoor/state/realmdoor/receipts.jsonl
gate() { dc exec -T -u new4 room1 env HOME=/home/new4 "$G" "$@"; }
hssh() { house ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/new4/ssh/known_hosts \
  -o IdentitiesOnly=yes -o IdentityAgent=none -o ConnectTimeout=8 -o LogLevel=ERROR -i /etc/new4/ssh/id_ed25519 -l new4 room1 "$@"; }
cid() { sed -n 's/.*"cred_id": *"\(c_[a-z2-7]*\)".*/\1/p' | head -1; }
# as ID RPCJSON: one JSON-RPC line through the house's SSH into room1's `new4-gate --stdio --as ID`
as() { printf '%s\n' "$2" | hssh "$G --stdio --as $1"; }
rpc() { printf '{"jsonrpc":"2.0","id":"%s","method":"tools/call","params":{"name":"%s","arguments":%s}}' "$1" "$2" "$3"; }
UNAUTH='"error":{"code":-32001,"message":"unauthorized"}'
mark() { echo "new4-mark-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"; }
SHELL_RE='^echo new4-mark-[0-9a-f]{24}$'

step "B1. issue a peer credential on room1 (no key material) and use it from the house"
P1=$(gate --cred issue --kind peer --principal router:house --role router --provider new4 --tools new4_node,new4_shell_exec --shell-cmd "$SHELL_RE" --ttl 1h | cid)
[ -n "$P1" ] || die "peer issue"
dc exec -T room1 sh -c "ls $P/realmdoor/clients 2>/dev/null | grep -c . || true" | grep -qx 0 && say "PASS  peer credential $P1 issued; room1 clients/ holds no key file" || die "check failed: peer credential P1 issued; room1 clients/ holds no ke"
M=$(mark); OUT=$(as "$P1" "$(rpc b1 new4_shell_exec "{\"node_id\":\"room1\",\"command\":\"echo $M\",\"operation_id\":\"b3-lab-$(date +%s)-1\"}")")
printf '%s\n' "$OUT" | grep -q '"id":"b1"' && printf '%s\n' "$OUT" | grep -q '"isError":false' && printf '%s\n' "$OUT" | grep -q -F "$M" \
  && say "PASS  scoped use over SSH: the allowed marker echo ran on room1" || die "scoped use: $(printf '%s' "$OUT" | cut -c1-200)"
dc exec -T room1 grep -F "\"cred_id\":\"$P1\"" $R | grep -q '"auth":"act_as"' && say "PASS  room1 receipt: cred_id $P1, auth act_as" || die "check failed: room1 receipt: cred_id P1, auth act_as"

step "B2. outside the scope"
OUT=$(as "$P1" "$(rpc b2 new4_shell_exec "{\"node_id\":\"room1\",\"command\":\"id\",\"operation_id\":\"b3-lab-$(date +%s)-2\"}")")
printf '%s\n' "$OUT" | grep -q 'shell_denied' && say "PASS  a command outside the regex: shell_denied" || die "out of regex: $OUT"
OUT=$(as "$P1" "$(rpc b3 new4_file_read "{\"node_id\":\"room1\",\"uri\":\"new4://alpha/room1/file/work/x\"}")")
printf '%s\n' "$OUT" | grep -q -F '"id":"b3","error":{"code":-32001,"message":"capability_denied"}' && say "PASS  a tool outside the credential: JSON-RPC -32001 capability_denied with the request id" || die "tool scope: $OUT"

step "B3. revoke, then restart the gateway: still refused"
gate --cred revoke "$P1" | grep -q '"revoked": true' || die "revoke"
OUT=$(as "$P1" "$(rpc b4 new4_node '{}')")
printf '%s\n' "$OUT" | grep -q -F "$UNAUTH" && say "PASS  revoked: unauthorized at once" || die "after revoke: $OUT"
BOOT1=$(dc exec -T room1 tail -1 $R | sed -n 's/.*"boot_id":"\([^"]*\)".*/\1/p')
dc exec -T room1 pkill -f 'realmdoor.mjs --serve' || die "could not stop room1's gateway"
i=0; until gate --call new4_node '{}' >/dev/null 2>&1; do i=$((i + 1)); [ "$i" -lt 30 ] || die "room1 gateway did not come back"; sleep 1; done
BOOT2=$(dc exec -T room1 grep '"phase":"cred_store"' $R | tail -1 | sed -n 's/.*"boot_id":"\([^"]*\)".*/\1/p')
[ -n "$BOOT2" ] && [ "$BOOT1" != "$BOOT2" ] && say "PASS  room1 gateway restarted (new boot); its cred_store receipt counts the revocation" || die "no restart seen"
OUT=$(as "$P1" "$(rpc b5 new4_node '{}')")
printf '%s\n' "$OUT" | grep -q -F "$UNAUTH" && say "PASS  after the restart the revoked credential is still refused" || die "after restart: $OUT"
dc exec -T room1 grep -F '"reason":"act_as_revoked"' $R | grep -q -F "\"cred_id\":\"$P1\"" && say "PASS  denied receipt: reason act_as_revoked, cred_id $P1" || die "check failed: denied receipt: reason act_as_revoked, cred_id P1"

step "B4. rotation"
P2=$(gate --cred issue --kind peer --principal router:house --tools new4_node,new4_shell_exec --shell-cmd "$SHELL_RE" --ttl 1h | cid)
P3=$(gate --cred rotate "$P2" --grace 0 | cid)
O2=$(as "$P2" "$(rpc b6 new4_node '{}')"); M=$(mark)
O3=$(as "$P3" "$(rpc b7 new4_shell_exec "{\"node_id\":\"room1\",\"command\":\"echo $M\",\"operation_id\":\"b3-lab-$(date +%s)-3\"}")")
printf '%s\n' "$O2" | grep -q -F "$UNAUTH" && printf '%s\n' "$O3" | grep -q -F "$M" && say "PASS  rotate --grace 0: $P2 refused at once, $P3 keeps the same scope and runs the marker" || die "rotation grace 0: $O2 / $O3"
P4=$(gate --cred rotate "$P3" --grace 3 | cid)
O3=$(as "$P3" "$(rpc b8 new4_node '{}')"); O4=$(as "$P4" "$(rpc b9 new4_node '{}')")
printf '%s\n' "$O3" | grep -q '"result"' && printf '%s\n' "$O4" | grep -q '"result"' && say "PASS  grace window: $P3 and $P4 both answer" || die "grace window"
sleep 4
O3=$(as "$P3" "$(rpc b10 new4_node '{}')"); O4=$(as "$P4" "$(rpc b11 new4_node '{}')")
printf '%s\n' "$O3" | grep -q -F "$UNAUTH" && printf '%s\n' "$O4" | grep -q '"result"' && say "PASS  after the window only $P4 answers" || die "after grace window"
gate --cred verify | grep -q '"ok": true' && say "PASS  room1 --cred verify" || die "check failed: room1 --cred verify"

step "B5. room1 chain and secrets"
V=$(dc exec -T room1 cat $R | house sh -c 'cat > /tmp/chain-b3.jsonl && new4ctl verify /tmp/chain-b3.jsonl') && say "PASS  room1 chain verified by new4ctl on the house: $V" || die "room1 chain: $V"
LEAK=$(dc exec -T room1 cat $P/realmdoor/config/node.token | dc exec -T room1 grep -c -F -f - $R || true)
[ "$LEAK" = 0 ] && say "PASS  room1's token is not in its receipts (matched by value on stdin)" || die "token in receipts"
echo "CREDENTIALS ACCEPTANCE PASS"
