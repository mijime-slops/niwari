# Development

This document covers local development checks, tests, end-to-end and Quint
verification, and self-hosting Niwari through Niwari. Contribution workflow is
in [CONTRIBUTING.md](../CONTRIBUTING.md); development host prerequisites are
also summarized in [setup.md](setup.md#requirements).

## Static analysis and Git hooks

Configuration is in `.golangci.yml` (golangci-lint) and `lefthook.yml` (Git
hooks). When using mise, `.mise.toml` pins matching versions of Go,
golangci-lint, and lefthook.

```bash
mise install   # installs go / golangci-lint / lefthook
make hooks     # pre-commit: lint + go mod tidy check / pre-push: go test
make lint
make fmt       # applies gofmt / goimports
make check     # lint + test
```

`make hooks` installs hooks into `.git/hooks`. To remove them, run
`lefthook uninstall`.

Other common commands:

```bash
make build       # builds static bin/niwari, bin/niwac, and bin/unitgate
make test        # go test ./...
make vet
go vet ./...
go test -race ./...
```

## Go + Rapid

```bash
go test ./...
go test -race ./...
go vet ./...
```

## Podman integration tests

These are opt-in and require local images.

OpenCode:

```bash
NIWARI_PODMAN_INTEGRATION=1 go test ./internal/runtime ./internal/server -run 'Test(Podman|NiwariPodman)Integration' -v
```

DeepSeek Harness:

```bash
NIWARI_DSH_PODMAN_INTEGRATION=1 go test ./internal/runtime ./internal/server -run 'Test(DSH|NiwariDSH)PodmanIntegration' -v
```

The dsh integration test verifies startup, health check, launch token,
read-only shared mount, recreation on config change, WebSocket upgrade, and
disconnection on logout.

## E2E against a running instance

Accesses a deployed Niwari at its real URL and verifies the Tailscale
certificate, authentication, legacy path redirects, OpenCode, dsh token
exchange, and session invalidation after logout. It does not build or start
containers. Replace the URL and password-file path with your deployment's
values.

```bash
NIWARI_E2E_BASE_URL=https://niwari.example.ts.net:8443 \
NIWARI_E2E_ADMIN_PASSWORD="$(sed -n 's/^Password: //p' ~/.config/niwari/niwari-admin.txt)" \
make e2e
```

| Variable | Default | Description |
|---|---|---|
| `NIWARI_E2E_BASE_URL` | Unset | Target URL. E2E is skipped when unset |
| `NIWARI_E2E_ADMIN_USERNAME` | `admin` | Administrator username |
| `NIWARI_E2E_ADMIN_PASSWORD` | Required | Administrator password |
| `NIWARI_E2E_MEMBER_USERNAME` | Unset | Username when verifying the proxy as a Member |
| `NIWARI_E2E_MEMBER_PASSWORD` | Unset | Password for the same |
| `NIWARI_E2E_DESTRUCTIVE` | Unset | `1` verifies that WebSockets are disconnected on logout |
| `NIWARI_E2E_INSECURE_TLS` | Unset | `1` allows self-signed certificates (not needed with Tailscale certificates) |

The `NIWARI_E2E_DESTRUCTIVE=1` test logs out the administrator, which also
disconnects other WebSockets opened as that administrator.

## Quint

The state models are listed in [spec/README.md](../spec/README.md).

```bash
npx @informalsystems/quint typecheck spec/auth.qnt
npx @informalsystems/quint typecheck spec/instances.qnt
npx @informalsystems/quint test spec/auth.qnt
npx @informalsystems/quint test spec/instances.qnt
npx @informalsystems/quint run spec/auth.qnt --max-samples=5000 --max-steps=15
npx @informalsystems/quint run spec/instances.qnt --max-samples=5000 --max-steps=20
```

The Makefile also provides `make spec-check`, `make spec-test`,
`make spec-run`, and `make spec-verify`. Unitgate tests are described in
[deploy/unitgate/README.md](../deploy/unitgate/README.md#tests).

## Developing niwari through niwari

Mounting the same host directory (for example `~/src`) into the workspaces of
OpenCode, dsh, and Hermes Agent lets every service edit the same checkout. All
users who have an instance of the same service — such as the administrator and
muse — share **the same working tree**.

```bash
# 1. Image with development tools (mise, git, C compiler; Go etc. installed per repository)
podman build -f deploy/opencode-dev.Containerfile -t localhost/opencode-dev:local .
```

```toml
# 2. Replace the image in the opencode service in services.toml and declare the mount
[[service]]
name  = "opencode"
image = "localhost/opencode-dev:local"
# Make /tmp executable. Without this, go cannot run test binaries
tmp_exec = true
idle_timeout = "2h"
# ... (defaults: path = "/" / aliases = ["/opencode"] / root_default = true)

[[service.mount]]
host   = "/home/<user>/src"
target = "/data/workspace/src"
```

Add the same `[[service.mount]]` for dsh or Hermes Agent, and
`/data/workspace/src` has the same contents (keep existing settings such as
`auth = "token"` for dsh).

```toml
[[service]]
name = "dsh"
# ... (existing path / auth / command / config_file, etc.)

[[service.mount]]
host   = "/home/<user>/src"
target = "/data/workspace/src"
```

3. `systemctl --user restart niwari`. Existing instances are recreated on next
   access (volumes are kept; with keep-id, file ownership inside the volume
   aligns with the gateway's Unix user).

Neither opencode-dev nor dsh bakes language toolchains into the image; both
include only mise. Install toolchains inside the IDE according to the
repository's `.mise.toml` the first time. Installs go into the `/data` instance
volume, so they survive container recreation.

```bash
cd /data/workspace/src/niwari
mise install
go version   # the Go version from .mise.toml (e.g. 1.26)
```

`.mise.toml` files under `/data/workspace` are trusted, so `mise trust` is not
needed. In directories without `.mise.toml`, it falls back to existing tools on
`PATH`.

Inside the IDE, `cd /data/workspace/src/niwari` and run `go build ./...`,
`go test ./...`, `go test -race ./...`, and `git` directly; edits and commits
go **straight into the host working tree**. Specify the git identity with
`git -c user.name=muse -c user.email=muse@example commit` and similar (the
image defaults to `niwari-dev`). For `-race`, the image includes gcc and
musl-dev and sets `CGO_ENABLED=1`.

- The host terminal and the IDE touch **the same checkout**. Be careful with
  concurrent edits
- The location for OpenCode worktree sessions (sessions started in a new
  worktree) is controlled by `NIWARI_OPENCODE_WORKTREE_DIR` (e.g.
  `/data/worktrees`). When unset, it uses OpenCode's default relative to the
  project's primary checkout
- There is no podman inside the container, so run Podman integration tests on
  the host (`NIWARI_*_INTEGRATION=1`)
- The mount target (`target`) can be any absolute path that does not collide
  with `/data` (the instance volume) or `/mnt/shared`
