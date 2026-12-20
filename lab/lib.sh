# Shared helpers for the lab scripts. Sourced, not run. A caller outside lab/ sets LAB first.
LAB=${LAB:-$(cd "$(dirname "$0")" && pwd)}
RT="$LAB/.runtime"
# Realm "alpha": the rooms the house manages. Realm "beta": installed separately, own client key.
ROOMS="room1 room2 room3 room4"
BETA_ROOMS="beta1"
ALL_ROOMS="$ROOMS $BETA_ROOMS"
NODES=/etc/new4/nodes.toml
NODES_BETA=/etc/new4/nodes-beta.toml
NODES_FOREIGN=/etc/new4/nodes-foreign.toml
dc() { docker compose -f "$LAB/compose.yaml" "$@"; }
house() { dc exec -T house "$@"; }
say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
die() { printf 'FAIL  %s\n' "$*"; exit 1; }
# Wait until every gateway of both realms answers from the house (up to $1 seconds).
wait_mesh() {
  i=0
  while [ "$i" -lt "${1:-90}" ]; do
    house new4ctl mesh status --nodes "$NODES" >/dev/null 2>&1 \
      && house new4ctl mesh status --nodes "$NODES_BETA" >/dev/null 2>&1 && return 0
    i=$((i + 1)); sleep 1
  done
  house new4ctl mesh status --nodes "$NODES" || true
  house new4ctl mesh status --nodes "$NODES_BETA" || true
  return 1
}
