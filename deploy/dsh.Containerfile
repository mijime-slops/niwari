FROM archlinux:latest

ARG DSH_VERSION=0.2.1-rc.5

# Pinned so a rebuild does not silently pick up a different mise.
ARG MISE_VERSION=2026.11.15

ENV DSH_HOME=/data \
    HOME=/data \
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
      procps-ng \
      ripgrep \
    && pacman -Scc --noconfirm

RUN npm install -g \
      --allow-scripts=@deepseek-ai/dsh-subprocess-local,koffi,node-pty,protobufjs \
      pnpm@11 "@deepseek-ai/dsh@${DSH_VERSION}" \
    && npm cache clean --force

# mise lets every repository under the mounted ~/src use the toolchains its
# .mise.toml pins (Go, Node, ...). Installs land on the instance volume
# (/data) and survive container recreation; the first command in a checkout is
# `mise install`. gcc and make are here so cgo and `go test -race` work after
# mise installs Go.
RUN curl -fsSL https://mise.run \
      | MISE_VERSION="$MISE_VERSION" MISE_INSTALL_PATH=/usr/local/bin/mise sh \
    && /usr/local/bin/mise --version

ENV PATH=/data/.local/share/mise/shims:$PATH \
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
