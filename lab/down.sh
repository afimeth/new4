#!/bin/sh
# Stop and remove the lab containers, network and volumes, and delete lab/.runtime (keys).
set -eu
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
dc down -v --remove-orphans --timeout 5 2>&1 | grep -v '^$' || true
rm -rf "$RT"
F=label=com.docker.compose.project=new4-lab
C=$(docker ps -a --filter "$F" -q | wc -l)
N=$(docker network ls --filter "$F" -q | wc -l)
V=$(docker volume ls --filter "$F" -q | wc -l)
[ "$C" = 0 ] && [ "$N" = 0 ] && [ "$V" = 0 ] && [ ! -e "$RT" ] \
  && say "PASS  lab removed (0 containers, 0 networks, 0 volumes, no lab/.runtime)" \
  || die "lab left behind: $C containers, $N networks, $V volumes"
