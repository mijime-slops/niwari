# OpenCode Web IDE with a development toolchain managed by mise: the image
# niwari uses to develop itself (go build/test, git) inside the gateway's own
# IDE.
#
#   podman build -f deploy/opencode-dev.Containerfile -t localhost/opencode-dev:local .
#
# Toolchains are not baked into the image. mise installs the versions each
# repository pins in .mise.toml into the instance volume (/data), so every
# directory under the mounted ~/src can use its own Go/Node/Rust versions.
# The first command in a new checkout is `mise install`; afterwards the shims
# on PATH resolve the project's versions. Without a .mise.toml, mise falls
# back to whatever tool is already on PATH.
#
# The upstream opencode image stays the runtime base; only mise and a few
# comforts are added so the agent working in the IDE can compile, run the unit
# tests (including the race detector) and use git against the mounted
# workspace. The service also needs tmp_exec = true: /tmp is mounted noexec by
# default, so the test binaries Go writes there cannot run.
# The base tag is pinned for manual builds; image-update.py overrides it with
# --build-arg so it can build and validate a newer upstream release without
# editing this file.
ARG OPENCODE_BASE=ghcr.io/anomalyco/opencode:2.4.2
FROM ${OPENCODE_BASE}

# Pinned so a rebuild does not silently pick up a different mise.
ARG MISE_VERSION=2026.11.15

RUN apk add --no-cache \
      bash \
      ca-certificates \
      gcc \
      git \
      make \
      musl-dev \
      ripgrep \
    && wget -qO- https://mise.run \
       | MISE_VERSION="$MISE_VERSION" MISE_INSTALL_PATH=/usr/local/bin/mise sh \
    && /usr/local/bin/mise --version

# CGO must stay on so `go test -race` can build its runtime; gcc and musl-dev
# above provide the C toolchain it needs on Alpine. Toolchains land on the
# instance volume so they survive container recreation; configs under the
# shared workspace are trusted so non-interactive agents do not have to run
# `mise trust` in every repository.

# Bash is the default shell for the agent. POSIX sh has no `time` keyword, so
# an agent writing `time VAR=value cmd` would run /usr/bin/time with the
# assignment as its program; under BusyBox 1.37 + musl 1.2.6 that vfork child
# then calls exit() and crashes. With bash the same line is a shell keyword.
ENV SHELL=/bin/bash \
    PATH=/data/.local/share/mise/shims:$PATH \
    CGO_ENABLED=1 \
    MISE_DATA_DIR=/data/.local/share/mise \
    MISE_CACHE_DIR=/data/.cache/mise \
    MISE_CONFIG_DIR=/data/.config/mise \
    MISE_STATE_DIR=/data/.local/state/mise \
    MISE_TRUSTED_CONFIG_PATHS=/data/workspace \
    MISE_YES=1 \
    # Sensible git identity defaults; override per commit with
    #   git -c user.name=... -c user.email=... commit
    GIT_AUTHOR_NAME=niwari-dev \
    GIT_AUTHOR_EMAIL=dev@niwari.invalid \
    GIT_COMMITTER_NAME=niwari-dev \
    GIT_COMMITTER_EMAIL=dev@niwari.invalid
