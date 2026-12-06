#!/bin/sh
# From inside the house: show the mesh, then prove every room with a fresh operation.
set -eu
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
step "mesh status (from house)"
house new4ctl mesh status --nodes "$NODES" || die "mesh status: not every room answers"
step "mesh prove (from house)"
rc=0; house new4ctl mesh prove --nodes "$NODES" --save /var/lib/new4/last-prove.json || rc=$?
exit $rc
