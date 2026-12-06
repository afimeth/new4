#!/bin/sh
# New4 node installer: deterministic and idempotent. Installs the Realmdoor node gateway for the current
# user, generates the node token locally (never printed), and optionally registers a systemd user service.
#   install.sh [--prefix DIR] [--node NAME] [--realm NAME] [--auth strict|legacy] [--no-service] [--dry-run]
# --auth (default strict) applies to a new config only: strict = scoped credentials, loopback-only bearer, shell only
# with a capability or an owner ask. An existing config is kept as it is.
# Re-running changes nothing that already exists. Nothing is sent anywhere.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
PREFIX="${NEW4_PREFIX:-$HOME/.local/share/new4-environment}"
NODE_NAME=$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo node); REALM="home"; SERVICE=1; DRY=0; AUTH=strict
while [ $# -gt 0 ]; do case "$1" in
  --prefix) PREFIX=$2; shift 2;; --node) NODE_NAME=$2; shift 2;; --realm) REALM=$2; shift 2;;
  --auth) AUTH=$2; shift 2;;
  --no-service) SERVICE=0; shift;; --dry-run) DRY=1; shift;;
  *) echo "unknown option: $1" >&2; exit 2;; esac; done
case "$AUTH" in strict|legacy) ;; *) echo "--auth must be strict or legacy" >&2; exit 2;; esac
say() { printf '%s\n' "$*"; }
run() { if [ "$DRY" = 1 ]; then say "would: $*"; else "$@"; fi; }
command -v node >/dev/null 2>&1 || { say "FAIL: Node.js 22 or newer is required"; exit 1; }
MAJOR=$(node -p 'process.versions.node.split(".")[0]')
[ "$MAJOR" -ge 22 ] || { say "FAIL: Node.js $MAJOR found, 22 or newer is required"; exit 1; }
GATE="$PREFIX/realmdoor"
run mkdir -p "$GATE/src" "$PREFIX/health" "$PREFIX/bin"
# B3: secret-bearing directories are 0700 each (mkdir -m -p would set the mode only on the last one).
for d in "$GATE/config" "$GATE/clients" "$GATE/state" "$GATE/state/realmdoor" "$GATE/state/realmdoor/asko"; do run install -d -m 700 "$d"; done
for f in "$HERE"/realmdoor/src/*.mjs; do run install -m 644 "$f" "$GATE/src/"; done
run install -m 644 "$HERE/realmdoor/package.json" "$GATE/"
run cp "$HERE/health/verify-receipts.mjs" "$HERE/health/new4-health.sh" "$PREFIX/health/"
if [ -f "$GATE/config/node.json" ]; then
  say "config: kept (already initialised)"
  if grep -q '"credentials_strict": *true' "$GATE/config/node.json"; then say "auth: kept (strict)"; else say "auth: kept (legacy)"; fi
else NEW4_AUTH="$AUTH" NEW4_GATE_ROOT="$GATE" run node "$GATE/src/realmdoor.mjs" --init "$NODE_NAME" "$REALM" >/dev/null; say "config: created for node '$NODE_NAME' in realm '$REALM' (token generated locally, not shown)"; say "auth: $AUTH"; fi
if [ "$DRY" = 0 ]; then
  printf '#!/bin/sh\nNEW4_GATE_ROOT="%s" exec node "%s/src/realmdoor.mjs" "$@"\n' "$GATE" "$GATE" > "$PREFIX/bin/new4-gate"
  printf '#!/bin/sh\nexec sh "%s/health/new4-health.sh" "%s" "$@"\n' "$PREFIX" "$PREFIX" > "$PREFIX/bin/new4-health"
  chmod 700 "$PREFIX/bin/new4-gate" "$PREFIX/bin/new4-health"
fi
if [ "$SERVICE" = 1 ] && command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
  UNIT="$HOME/.config/systemd/user/new4-environment-realmdoor.service"
  if [ "$DRY" = 0 ]; then mkdir -p "$(dirname "$UNIT")"; cat > "$UNIT" <<UNITEOF
[Unit]
Description=New4 Environment - Realmdoor node gateway (loopback only)
[Service]
Type=simple
Environment=NEW4_GATE_ROOT=$GATE
ExecStart=$(command -v node) $GATE/src/realmdoor.mjs --serve
WorkingDirectory=$GATE
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
UMask=0077
MemoryMax=384M
[Install]
WantedBy=default.target
UNITEOF
  fi
  run systemctl --user daemon-reload; run systemctl --user enable --now new4-environment-realmdoor.service
  say "service: new4-environment-realmdoor (systemd user unit)"
else say "service: not registered (start with: $PREFIX/bin/new4-gate --serve)"; fi
say "installed: $PREFIX"
say "next: $PREFIX/bin/new4-health"
say "next: $PREFIX/bin/new4-gate --cred issue --principal NAME --tools new4_node_status --ttl 24h   (prints the cred id and key file path, never a key)"
