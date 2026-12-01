FROM archlinux:latest

# The shiguredo fork, built from source. Pinning the commit keeps rebuilds
# reproducible; bump it (and rebuild the image) to follow the fork.
ARG DSH_FORK_REPO=https://github.com/shiguredo/deepseek-harness.git
ARG DSH_FORK_COMMIT=75539d934ed5330a946b964264b77f323f5f5695
ARG PNPM_VERSION=11.28.5

# Pinned so a rebuild does not silently pick up a different mise.
ARG MISE_VERSION=2026.11.15

ENV DSH_HOME=/data \
    TMPDIR=/data/tmp \
    NPM_CONFIG_UPDATE_NOTIFIER=false

RUN pacman -Syu --noconfirm --needed \
      ca-certificates \
      catatonit \
      curl \
      gcc \
      git \
      iproute2 \
      make \
      nodejs \
      npm \
      pkgconf \
      procps-ng \
      python \
      ripgrep \
    && pacman -Scc --noconfirm

# Build the fork in /opt. The monorepo is not published as an npm package, so
# the CLI runs from its build output; keep the whole checkout (including the
# pnpm-linked node_modules) and remove only the git metadata. HOME is /root
# for the build so pnpm's caches do not land in the /data image layer that the
# instance volume masks at runtime.
RUN git init /opt/deepseek-harness \
    && cd /opt/deepseek-harness \
    && git remote add origin "$DSH_FORK_REPO" \
    && git fetch --depth 1 origin "$DSH_FORK_COMMIT" \
    && git checkout --detach FETCH_HEAD \
    && npm install -g "pnpm@$PNPM_VERSION" \
    && HOME=/root pnpm install --frozen-lockfile \
    && HOME=/root pnpm run build \
    && rm -rf .git /root/.cache /root/.local /root/.npm

# Absolute /usr/bin/node keeps dsh on the image's Node, even inside a project
# whose .mise.toml pins another version.
RUN printf '#!/bin/sh\nexec /usr/bin/node /opt/deepseek-harness/apps/cli/lib/bin.js "$@"\n' \
      > /usr/local/bin/dsh \
    && chmod 0755 /usr/local/bin/dsh

# mise lets every repository under the mounted ~/src use the toolchains its
# .mise.toml pins (Go, Node, ...). Installs land on the instance volume
# (/data) and survive container recreation; the first command in a checkout is
# `mise install`. gcc and make are here so cgo and `go test -race` work after
# mise installs Go.
RUN curl -fsSL https://mise.run \
      | MISE_VERSION="$MISE_VERSION" MISE_INSTALL_PATH=/usr/local/bin/mise sh \
    && /usr/local/bin/mise --version

ENV HOME=/data \
    PATH=/data/.local/share/mise/shims:$PATH \
    MISE_DATA_DIR=/data/.local/share/mise \
    MISE_CACHE_DIR=/data/.cache/mise \
    MISE_CONFIG_DIR=/data/.config/mise \
    MISE_STATE_DIR=/data/.local/state/mise \
    MISE_TRUSTED_CONFIG_PATHS=/data/workspace \
    MISE_YES=1

RUN mkdir -p /data /data/tmp /workspace

WORKDIR /data

EXPOSE 3080

ENTRYPOINT ["/usr/bin/catatonit", "--"]
CMD ["dsh", "--profile", "web", "--patch", "/config/dsh-provider.patch.yml", "--no-open", "--host", "127.0.0.1", "--port", "3080"]
