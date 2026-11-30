# OpenCode Web IDE with a full development toolchain: the image niwari uses
# to develop niwari itself (go build/test, git) inside the gateway's own IDE.
#
#   podman build -f deploy/opencode-dev.Containerfile -t localhost/opencode-dev:local .
#
# The upstream opencode image stays the runtime base; only the toolchain and
# a few comforts are added so the agent working in the IDE can compile, run
# the unit tests and use git against the mounted workspace.
FROM golang:1.26.0-alpine AS go

FROM ghcr.io/anomalyco/opencode:2.4.2

COPY --from=go /usr/local/go /usr/local/go

RUN apk add --no-cache \
      ca-certificates \
      git \
      make \
      ripgrep

ENV PATH=/usr/local/go/bin:$PATH \
    CGO_ENABLED=0 \
    # Sensible git identity defaults; override per commit with
    #   git -c user.name=... -c user.email=... commit
    GIT_AUTHOR_NAME=niwari-dev \
    GIT_AUTHOR_EMAIL=dev@niwari.invalid \
    GIT_COMMITTER_NAME=niwari-dev \
    GIT_COMMITTER_EMAIL=dev@niwari.invalid
