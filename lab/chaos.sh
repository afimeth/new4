#!/bin/sh
# Chaos: kill room2's gateway without warning and restart the whole room3 container, then prove
# again. Those two chains must continue under a new boot id; room1 and room4 must be untouched.
set -eu
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
KILL=room2
RESTART=room3
B=/var/lib/new4/chaos-baseline.json

step "baseline: prove every room and record boot ids and chain heads"
house new4ctl mesh prove --nodes "$NODES" --save "$B" >/dev/null || { house new4ctl mesh prove --nodes "$NODES"; die "baseline prove failed"; }
say "PASS  baseline recorded"

gw_pid() { dc exec -T "$1" pgrep -f 'realmdoor.mjs --serve' 2>/dev/null | head -1; }

step "kill -9 the gateway in $KILL"
OLD=$(gw_pid $KILL)
[ -n "$OLD" ] || die "$KILL: no gateway process found"
dc exec -T $KILL pkill -9 -f 'realmdoor.mjs --serve'
i=0; NEW=
while [ $i -lt 30 ]; do NEW=$(gw_pid $KILL || true); [ -n "$NEW" ] && [ "$NEW" != "$OLD" ] && break; i=$((i + 1)); sleep 1; done
[ -n "$NEW" ] && [ "$NEW" != "$OLD" ] && say "PASS  $KILL gateway pid $OLD killed, supervisor started pid $NEW" || die "$KILL gateway did not come back"

step "restart the $RESTART container"
S1=$(docker inspect -f '{{.State.StartedAt}}' "$(dc ps -q $RESTART)")
dc restart -t 5 $RESTART >/dev/null
S2=$(docker inspect -f '{{.State.StartedAt}}' "$(dc ps -q $RESTART)")
[ "$S1" != "$S2" ] && say "PASS  $RESTART container restarted (started $S1 -> $S2)" || die "$RESTART did not restart"

step "wait for the mesh"
wait_mesh 90 || die "mesh did not recover within 90 s"
say "PASS  all four gateways answer again"

step "prove against the baseline"
rc=0; house new4ctl mesh prove --nodes "$NODES" --baseline "$B" --expect-restart $KILL,$RESTART || rc=$?
exit $rc
