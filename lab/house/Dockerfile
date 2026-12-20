# The house: Fedora with new4ctl (built here in a Rust stage), an SSH client, Node.js with the fabric
# router, and the nodes files.
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -p new4ctl

FROM node:24-bookworm-slim AS node

FROM fedora:latest
RUN dnf -y install --setopt=install_weak_deps=False openssh-clients libstdc++ \
 && dnf clean all
COPY --from=build /src/target/release/new4ctl /usr/local/bin/new4ctl
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY fabric/src/fabric-router.mjs /opt/new4/fabric/src/fabric-router.mjs
COPY lab/house/realms-check.mjs /opt/new4/realms-check.mjs
COPY alexandria/bin /opt/new4/alexandria/bin
COPY alexandria/src /opt/new4/alexandria/src
COPY alexandria/migrations /opt/new4/alexandria/migrations
COPY alexandria/package.json /opt/new4/alexandria/package.json
COPY lab/house/heartbeat-collect.mjs /opt/new4/heartbeat-collect.mjs
COPY lab/house/nodes.toml /etc/new4/nodes.toml
COPY lab/house/nodes-beta.toml /etc/new4/nodes-beta.toml
COPY lab/house/nodes-foreign.toml /etc/new4/nodes-foreign.toml
COPY lab/house/entrypoint.sh /usr/local/bin/house-entrypoint
RUN chmod 755 /usr/local/bin/house-entrypoint && chmod -R a+rX /opt/new4 && mkdir -p /var/lib/new4 \
 && new4ctl --version && node --version
ENTRYPOINT ["/usr/local/bin/house-entrypoint"]
CMD ["sleep", "infinity"]
