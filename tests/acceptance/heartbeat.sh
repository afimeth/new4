#!/bin/sh
# Acceptance: Alexandria's heartbeat.db fed from the lab's real workers (needs the lab up: sh lab/up.sh).
# Naming in this file: the controller is the Fedora container (compose service "house"); workers are
# the Debian containers (compose services room1..room4 of realm alpha, beta1 of realm beta).
# On the controller: a collector (lab/house/heartbeat-collect.mjs) takes node_id and boot_id from each
# alpha worker's real new4_node reply (new4ctl over pinned-key SSH), writes one beat each with ttl 6 s and
# provenance, into a controller-local heartbeat.db. No mocks. Proves:
#   a. all four alpha workers PASS in `alexandria liveness`
#   b. worker room3's container stopped: room3 turns STALE within ttl+margin, the others stay PASS
#   c. room3 started again: new boot_id, the collector's next beat is accepted, PASS again
#   d. a beat for room3 with the OLD boot_id after the new one is refused
#   e. a beat with a lower lease_epoch is refused
#   f. beta1 is never written into alpha's heartbeat.db
# Limit: the controller writes the beats; a worker does not authenticate its own beat (credentials brick).
set -u
LAB=$(cd "$(dirname "$0")/../../lab" && pwd)
. "$LAB/lib.sh"
D=/var/lib/new4/alexandria
AX=/opt/new4/alexandria/bin/alexandria.mjs
COL=/opt/new4/heartbeat-collect.mjs
TTL=6000
MARGIN=6
FAIL=0
ok() { say "PASS  $*"; }
bad() { say "FAIL  $*"; FAIL=1; }
ax() { house node $AX "$@" --dir $D; }
collect() { house node $COL --dir $D --nodes "$NODES" --realm alpha --ttl-ms $TTL "$@"; }
# status and boot id of one node from `alexandria liveness`
field() { ax liveness --node "$1" | sed -n "s/.*\"$2\": *\"\([^\"]*\)\".*/\1/p"; }
finish() { [ "$FAIL" = 0 ] && say "RESULT PASS" || say "RESULT FAIL"; exit "$FAIL"; }
# Always leave room3 running, whatever happens.
trap 'dc start room3 >/dev/null 2>&1 || true' EXIT

step "setup: heartbeat.db in a controller-local state dir"
house rm -rf $D
ax_init=$(house node $AX init $D) || { say "$ax_init"; die "alexandria init"; }
house test -f $D/heartbeat.db && ok "heartbeat.db initialised on the controller ($D), nodes file is alpha only" || die "no heartbeat.db"
house grep -q beta1 "$NODES" && die "beta1 is listed in the alpha nodes file"

step "a. collect one round from the four alpha workers"
collect || die "collector failed"
for N in $ROOMS; do
  S=$(field $N status); B=$(field $N boot_id)
  [ "$S" = PASS ] && [ -n "$B" ] && ok "$N liveness PASS (boot $B, ttl ${TTL} ms)" || bad "$N liveness '$S'"
done
P=$(ax liveness | grep -c '"node_id"')
[ "$P" = 4 ] && ok "liveness lists exactly 4 nodes" || bad "liveness lists $P nodes"
PROV=$(house node -e "const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync('$D/heartbeat.db');console.log(d.prepare(\"select provenance from beats where node_id='room1'\").get().provenance)")
case "$PROV" in *'"collector":"heartbeat-collect.mjs"'*'"transport":"ssh-pinned:new4ctl-mesh-status(new4_node)"'*) ok "provenance recorded: $PROV";; *) bad "provenance: $PROV";; esac
[ "$FAIL" = 0 ] || finish
OLD_BOOT=$(field room3 boot_id)

step "b. stop the room3 worker container, keep collecting"
dc stop -t 5 room3 >/dev/null
T0=$(date +%s)
collect --seconds 8 --interval-ms 2000
T1=$(date +%s)
S3=$(field room3 status); EL=$((T1 - T0))
[ "$S3" = STALE ] && [ "$EL" -le $((TTL / 1000 + MARGIN)) ] && ok "room3 STALE ${EL} s after its container stopped (ttl $((TTL / 1000)) s + margin ${MARGIN} s)" || bad "room3 is '$S3' after ${EL} s"
for N in room1 room2 room4; do
  S=$(field $N status)
  [ "$S" = PASS ] && ok "$N still PASS while room3 is down" || bad "$N is '$S'"
done

step "c. start room3 again, collect, expect a new boot id"
dc start room3 >/dev/null
wait_mesh 90 || die "mesh did not come back"
collect
NEW_BOOT=$(field room3 boot_id); S3=$(field room3 status)
[ -n "$NEW_BOOT" ] && [ "$NEW_BOOT" != "$OLD_BOOT" ] && ok "room3 gateway has a new boot id ($OLD_BOOT -> $NEW_BOOT) and the collector's beat with it was accepted" || bad "boot id $OLD_BOOT -> $NEW_BOOT"
[ "$S3" = PASS ] && ok "room3 PASS again" || bad "room3 is '$S3'"
N=$(house node -e "const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync('$D/heartbeat.db');console.log(d.prepare(\"select count(distinct boot_id) c from beats where node_id='room3'\").get().c)")
[ "$N" = 2 ] && ok "room3 has beats under 2 boot ids, the older ones kept" || bad "room3 boot ids in beats: $N"

step "d. a beat for room3 with the OLD boot id is refused"
rc=0; E=$(house node $AX beat --dir $D --node room3 --boot "$OLD_BOOT" --epoch 1 --source-clock "$(date -u +%FT%TZ)" --ttl-ms $TTL 2>&1) || rc=$?
say "      $E"
[ "$rc" = 1 ] && case "$E" in *OLD_BOOT_ID*) true;; *) false;; esac && ok "old boot id refused (exit $rc)" || bad "old boot id not refused (exit $rc)"
[ "$(field room3 boot_id)" = "$NEW_BOOT" ] && ok "room3's latest boot is still $NEW_BOOT" || bad "latest boot changed"

step "e. a beat with a lower lease_epoch is refused"
rc=0; E=$(house node $AX beat --dir $D --node room3 --boot "$NEW_BOOT" --epoch 0 --source-clock "$(date -u +%FT%TZ)" --ttl-ms $TTL 2>&1) || rc=$?
say "      $E"
[ "$rc" = 1 ] && case "$E" in *STALE_LEASE_EPOCH*) true;; *) false;; esac && ok "lease_epoch 0 after epoch 1 refused (exit $rc)" || bad "lower epoch not refused (exit $rc)"

step "f. beta1 is never written into alpha's heartbeat.db"
B=$(house node -e "const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync('$D/heartbeat.db');console.log(d.prepare(\"select count(*) c from beats where node_id like 'beta%'\").get().c)")
[ "$B" = 0 ] && ok "no beta1 row in beats" || bad "$B beta rows"
ax liveness | grep -q beta && bad "beta appears in liveness" || ok "beta1 is absent from liveness"
house new4ctl mesh status --nodes "$NODES_BETA" | grep -q '^beta1 .* yes$' && ok "control: beta1 is up and answering in its own realm, and still was not collected" || bad "control: beta1 not answering"

finish
