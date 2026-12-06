# A room: Debian stable-slim, Node.js from the official Node image, sshd, user "new4".
# New4 itself is installed at container start by the repo's own install/install.sh, so every
# room gets its own node name and its own locally generated token.
FROM node:24-bookworm-slim AS node

FROM debian:stable-slim
COPY --from=node /usr/local/bin/node /usr/local/bin/node
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server procps \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
 && useradd --create-home --shell /bin/sh new4 \
 && mkdir -p /run/sshd \
 && node --version
COPY install /opt/new4-src/install
COPY realmdoor /opt/new4-src/realmdoor
COPY health /opt/new4-src/health
COPY lab/room/sshd.conf /etc/ssh/sshd_config.d/new4-lab.conf
COPY lab/room/entrypoint.sh /usr/local/bin/room-entrypoint
# Source files may be private on the build host; the room user only needs to read them.
RUN chmod -R a+rX /opt/new4-src && chmod 755 /usr/local/bin/room-entrypoint
ENTRYPOINT ["/usr/local/bin/room-entrypoint"]
