#!/bin/sh
# Acceptance: the house-and-rooms lab. up -> prove -> chaos -> prove -> realms -> heartbeat -> credentials -> down.
# Exits non-zero on any failure; the lab is always removed at the end.
set -u
LAB=$(cd "$(dirname "$0")/../../lab" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
FAIL=0
cleanup() { sh "$LAB/down.sh" || FAIL=1; }
trap cleanup EXIT
run() {
  printf '\n######## %s\n' "$(basename "$1")"
  if sh "$1"; then printf 'STEP PASS  %s\n' "$(basename "$1")"; else printf 'STEP FAIL  %s\n' "$(basename "$1")"; FAIL=1; fi
}
sh "$LAB/down.sh" >/dev/null 2>&1 || true
run "$LAB/up.sh"
[ "$FAIL" = 0 ] && run "$LAB/prove.sh"
[ "$FAIL" = 0 ] && run "$LAB/chaos.sh"
[ "$FAIL" = 0 ] && run "$LAB/prove.sh"
[ "$FAIL" = 0 ] && run "$HERE/realms.sh"
[ "$FAIL" = 0 ] && run "$HERE/heartbeat.sh"
[ "$FAIL" = 0 ] && run "$HERE/credentials.sh"
trap - EXIT
printf '\n######## down.sh\n'
cleanup
if [ "$FAIL" = 0 ]; then echo "LAB ACCEPTANCE PASS"; else echo "LAB ACCEPTANCE FAIL"; fi
exit $FAIL
