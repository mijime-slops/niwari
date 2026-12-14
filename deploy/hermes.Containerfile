# Hermes Agent behind Niwari.
#
# The official image (nousresearch/hermes-agent) is built around s6-overlay:
# it starts as root, remaps its own user, and refuses to run under an
# arbitrary --user. Niwari runs every service container as 1000:1000 with a
# read-only root filesystem and one writable /data volume, so this image
# replaces the s6 entrypoint with a small non-root launcher. All mutable
# state (config, sessions, skills, memories, logs) lives under /data.
#
# The dashboard itself binds to 127.0.0.1, so Hermes does not start its own
# login gate. nginx listens on the published port and enforces the per-instance
# Basic credential Niwari injects (OPENCODE_PASSWORD), which gives a single
# sign-in through the gateway instead of a second Hermes login form.
FROM docker.io/nousresearch/hermes-agent:v0.23.6@sha256:0baca7f8fc79c3cac0b06d3537e8d2e98b5ee1283f2d7d73a763d42cabfa579b

USER root

RUN apt-get update \
    && apt-get install -y --no-install-recommends nginx \
    && rm -rf /var/lib/apt/lists/*

COPY deploy/nginx-niwari.conf /etc/nginx/niwari.conf
COPY deploy/hermes-entrypoint.sh /usr/local/bin/hermes-entrypoint.sh
RUN chmod 0755 /usr/local/bin/hermes-entrypoint.sh

# Keep Hermes' runtime state in the Niwari instance volume. The official
# image defaults to /opt/data, which is not writable here; /data is the only
# writable path and is persisted per user/service instance.
ENV HERMES_HOME=/data \
    HERMES_WRITE_SAFE_ROOT=/data \
    HOME=/data \
    XDG_CONFIG_HOME=/data/.config \
    XDG_DATA_HOME=/data/.local/share \
    XDG_STATE_HOME=/data/.local/state \
    XDG_CACHE_HOME=/data/.cache \
    XDG_RUNTIME_DIR=/tmp/hermes-runtime \
    HERMES_DASHBOARD_HOST=127.0.0.1 \
    HERMES_DASHBOARD_PORT=9119 \
    NIWARI_HERMES_PORT=9120

USER 1000:1000

EXPOSE 9120

ENTRYPOINT ["/usr/local/bin/hermes-entrypoint.sh"]
