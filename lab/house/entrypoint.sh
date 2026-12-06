#!/bin/sh
# House start: copy the lab client keys (one per realm) and known_hosts into place with strict permissions.
set -eu
K=/run/new4-keys
install -d -m 700 /etc/new4/ssh
install -m 600 "$K/id_ed25519" /etc/new4/ssh/id_ed25519
install -m 600 "$K/id_ed25519_beta" /etc/new4/ssh/id_ed25519_beta
install -m 644 "$K/known_hosts" /etc/new4/ssh/known_hosts
exec "$@"
