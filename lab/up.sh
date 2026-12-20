#!/bin/sh
# Build the lab, generate lab-only SSH keys, start house + four alpha rooms + beta1, wait until all
# gateways answer.
set -eu
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
command -v docker >/dev/null 2>&1 || die "docker is required"

step "build images (house: Fedora + new4ctl + fabric router, rooms: Debian + Node.js + sshd)"
dc build --quiet
say "PASS  images built"

step "lab keys in lab/.runtime (generated here, git-ignored, never leave this machine)"
FRESH=0
mkdir -p "$RT/house"
for r in $ALL_ROOMS; do mkdir -p "$RT/rooms/$r"; done
NEED=0
[ -f "$RT/house/id_ed25519" ] || NEED=1
[ -f "$RT/house/id_ed25519_beta" ] || NEED=1
for r in $ALL_ROOMS; do [ -f "$RT/rooms/$r/ssh_host_ed25519_key" ] || NEED=1; done
if [ "$NEED" = 1 ]; then
  # ssh-keygen runs in the house image, so the host needs nothing but docker.
  docker run --rm --network none --entrypoint sh -v "$RT:/out" new4-lab/house:dev -euc '
    [ -f /out/house/id_ed25519 ] || ssh-keygen -q -t ed25519 -N "" -C new4-lab-house -f /out/house/id_ed25519
    [ -f /out/house/id_ed25519_beta ] || ssh-keygen -q -t ed25519 -N "" -C new4-lab-house-beta -f /out/house/id_ed25519_beta
    for r in '"$ALL_ROOMS"'; do
      [ -f /out/rooms/$r/ssh_host_ed25519_key ] || ssh-keygen -q -t ed25519 -N "" -C "new4-lab-$r" -f /out/rooms/$r/ssh_host_ed25519_key
    done
    chown -R '"$(id -u):$(id -g)"' /out'
  FRESH=1
  say "PASS  generated a client key per realm for the house and a host key for each room"
else
  say "PASS  kept existing lab keys"
fi
: > "$RT/house/known_hosts.tmp"
# Each realm's client key is authorized only on that realm's rooms.
for r in $ROOMS; do cp "$RT/house/id_ed25519.pub" "$RT/rooms/$r/authorized_keys"; done
for r in $BETA_ROOMS; do cp "$RT/house/id_ed25519_beta.pub" "$RT/rooms/$r/authorized_keys"; done
for r in $ALL_ROOMS; do
  printf '%s %s\n' "$r" "$(cut -d' ' -f1,2 "$RT/rooms/$r/ssh_host_ed25519_key.pub")" >> "$RT/house/known_hosts.tmp"
done
mv "$RT/house/known_hosts.tmp" "$RT/house/known_hosts"
chmod 600 "$RT/house/id_ed25519" "$RT/house/id_ed25519_beta" "$RT"/rooms/*/ssh_host_ed25519_key
say "PASS  known_hosts pins the five room host keys (strict checking, no trust on first use)"

step "start house and rooms on an internal network"
if [ "$FRESH" = 1 ]; then dc up -d --force-recreate --no-build; else dc up -d --no-build; fi
NET=$(docker network inspect -f '{{.Internal}}' new4-lab_rooms)
[ "$NET" = true ] && say "PASS  network new4-lab_rooms is internal (no route out)" || die "network is not internal"
PUB=$(for c in $(dc ps -q); do docker port "$c"; done | wc -l)
[ "$PUB" = 0 ] && say "PASS  no container publishes a port to the host" || die "a container publishes a port"

step "wait for all five gateways (realm alpha: four rooms, realm beta: beta1) to answer through SSH"
wait_mesh 90 || die "not all gateways answered within 90 s"
house new4ctl mesh status --nodes "$NODES"
house new4ctl mesh status --nodes "$NODES_BETA"
say "PASS  lab is up"
