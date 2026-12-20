#!/bin/sh
# Room start: install keys, install New4 (idempotent), start sshd, then keep the gateway running.
# B3: rooms install with --auth legacy until the lab wires peer credentials into authorized_keys (B3-SPEC 3.12);
# tests/acceptance/credentials.sh issues and uses peer credentials on room1 explicitly.
set -eu
: "${ROOM_NAME:?ROOM_NAME is required}"
: "${ROOM_REALM:?ROOM_REALM is required}"
K=/run/new4-keys
U=new4
H=/home/$U
P=$H/.local/share/new4-environment
install -m 600 -o root -g root "$K/ssh_host_ed25519_key" /etc/ssh/ssh_host_ed25519_key
install -m 644 -o root -g root "$K/ssh_host_ed25519_key.pub" /etc/ssh/ssh_host_ed25519_key.pub
install -d -m 700 -o $U -g $U "$H/.ssh"
install -m 600 -o $U -g $U "$K/authorized_keys" "$H/.ssh/authorized_keys"
as_user() { runuser -u $U -- env HOME="$H" PATH=/usr/local/bin:/usr/bin:/bin "$@"; }
as_user sh /opt/new4-src/install/install.sh --node "$ROOM_NAME" --realm "$ROOM_REALM" --auth legacy --no-service
/usr/sbin/sshd -e
echo "room $ROOM_NAME: sshd up"
# Tiny supervisor: if the gateway dies (for example killed by lab/chaos.sh), start it again.
while :; do
  echo "room $ROOM_NAME: starting gateway"
  rc=0; as_user "$P/bin/new4-gate" --serve || rc=$?
  echo "room $ROOM_NAME: gateway exited (status $rc), restarting in 1 s"
  sleep 1
done
