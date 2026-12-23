# Development

Local checks, tests, E2E/Quint verification, and self-hosting Niwari through Niwari. Workflow: [CONTRIBUTING.md](../CONTRIBUTING.md); host prerequisites: [setup.md](setup.md#requirements).

## Static analysis and Git hooks

Config: `.golangci.yml` (golangci-lint) and `lefthook.yml` (hooks). `.mise.toml` pins matching Go/golangci-lint/lefthook versions.

```bash
mise install   # installs Go / golangci-lint / lefthook
make hooks     # pre-commit: lint + go mod tidy check; pre-push: go test
make lint
make fmt       # gofmt / goimports
make check     # lint + test
# remove hooks: lefthook uninstall
make build     # static bin/niwari, bin/niwari-cli, bin/niwac, bin/niwamon, bin/image-update, bin/otari-model-sync
make test && go vet ./... && go test -race ./...
```

Go tests include Rapid property-based tests (`pgregory.net/rapid`).

## Podman integration tests (opt-in, local images)

```bash
NIWARI_PODMAN_INTEGRATION=1 go test ./internal/runtime ./internal/server -run 'Test(Podman|NiwariPodman)Integration' -v
NIWARI_DSH_PODMAN_INTEGRATION=1 go test ./internal/runtime ./internal/server -run 'Test(DSH|NiwariDSH)PodmanIntegration' -v
```

dsh test verifies startup, health check, launch token, read-only shared mount, recreation on config change, WebSocket upgrade, and disconnect on logout.

## E2E against a running instance

Accesses a deployed Niwari at its real URL; verifies Tailscale certificate, auth, legacy path redirects, OpenCode, dsh token exchange, and session invalidation after logout. Does not build/start containers.

```bash
NIWARI_E2E_BASE_URL=https://niwari.example.ts.net:8443 \
NIWARI_E2E_ADMIN_PASSWORD="$(sed -n 's/^Password: //p' ~/.config/niwari/niwari-admin.txt)" \
make e2e
```

| Variable | Default | Description |
|---|---|---|
| `NIWARI_E2E_BASE_URL` | Unset | Target URL; E2E skipped when unset |
| `NIWARI_E2E_ADMIN_USERNAME` | `admin` | Administrator username |
| `NIWARI_E2E_ADMIN_PASSWORD` | Required | Administrator password |
| `NIWARI_E2E_MEMBER_USERNAME` | Unset | Username when verifying proxy as member |
| `NIWARI_E2E_MEMBER_PASSWORD` | Unset | Password for that member |
| `NIWARI_E2E_DESTRUCTIVE` | Unset | `1` verifies WebSockets disconnect on logout (logs out admin, disconnecting other admin WebSockets) |
| `NIWARI_E2E_INSECURE_TLS` | Unset | `1` allows self-signed certs (unneeded with Tailscale certs) |

## Quint

Models: [spec/README.md](../spec/README.md).

```bash
npx @informalsystems/quint typecheck spec/auth.qnt
npx @informalsystems/quint typecheck spec/instances.qnt
npx @informalsystems/quint test spec/auth.qnt
npx @informalsystems/quint test spec/instances.qnt
npx @informalsystems/quint run spec/auth.qnt --max-samples=5000 --max-steps=15
npx @informalsystems/quint run spec/instances.qnt --max-samples=5000 --max-steps=20
```

Makefile also has `spec-check`, `spec-test`, `spec-run`, `spec-verify`. `niwamon` tests: [deploy/niwamon/README.md](../deploy/niwamon/README.md#tests).

## Developing Niwari through Niwari

Mount the same host dir (e.g. `~/src`) into OpenCode, dsh, and Hermes workspaces so every service edits one checkout; all users with an instance of the same service (e.g. admin and `example`) share **the same working tree**.

```bash
podman build -f deploy/opencode-dev.Containerfile -t localhost/opencode-dev:local .
```

```toml
[[service]]
name  = "opencode"
image = "localhost/opencode-dev:local"
tmp_exec = true        # Go needs executable /tmp for test binaries
idle_timeout = "2h"
# defaults: path="/" aliases=["/opencode"] root_default=true

[[service.mount]]
host   = "/home/<user>/src"
# Example target; adjust to your workspace (the dev images trust /data/workspace for mise).
target = "/data/workspace/src"
```

Add the same `[[service.mount]]` to dsh or Hermes (keep existing settings such as dsh `auth = "token"`), then `systemctl --user restart niwari`. Existing instances recreate on next access (volumes kept; with keep-id file ownership inside the volume aligns with gateway Unix user).

Neither dev image bakes toolchains; both include mise. In the IDE `cd` to the mounted checkout (e.g. `<target>/niwari`, such as `/data/workspace/src/niwari`) and run `mise install`, then `go version` matches `.mise.toml` (e.g. 1.26). Paths under `/data/workspace` are trusted for mise in the dev images so `mise trust` is unneeded there (run `mise trust` for another mount target); without `.mise.toml` it falls back to `PATH`. Install toolchains into `/data` instance volume so they survive recreation. Inside the IDE run `go build ./...`, `go test ./...`, `go test -race ./...`, `git`; edits and commits go straight into the host working tree (set identity with `git -c user.name=example -c user.email=example@example commit`; image defaults to `niwari-dev`). `-race` works because the image includes gcc/musl-dev and sets `CGO_ENABLED=1`.

- Host terminal and IDE touch **the same checkout**; watch concurrent edits.
- `NIWARI_OPENCODE_WORKTREE_DIR` (e.g. `/data/worktrees`) controls OpenCode worktree session location; unset uses OpenCode's default relative to primary checkout.
- No Podman inside the container; run Podman integration tests on the host (`NIWARI_*_INTEGRATION=1`).
- Mount `target` can be any absolute path not colliding with `/data` (instance volume) or `/mnt/shared`.
