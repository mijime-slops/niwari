# Contributing to Niwari

Keep changes consistent with Niwari's boundaries: single-host tailnet gateway, per-user/per-service containers, explicit permissions, and human approval for production changes.

## Development

Prerequisites: Linux, Go 1.26+ (tool versions pinned in `.mise.toml`; run `mise install` if using mise), optional Podman for integration tests, and `golangci-lint` + `lefthook` from mise.

```bash
make build   # static bin/niwari, bin/niwari-cli, bin/niwac, bin/niwamon, bin/image-update, bin/otari-model-sync
make hooks   # optional pre-commit/pre-push hooks
make test    # go test ./...
make lint    # golangci-lint run ./...
make check   # lint + test
make fmt
go vet ./...
go test -race ./...
```

Podman integration tests are opt-in:

```bash
NIWARI_PODMAN_INTEGRATION=1 go test ./internal/runtime ./internal/server -run 'Test(Podman|NiwariPodman)Integration' -v
NIWARI_DSH_PODMAN_INTEGRATION=1 go test ./internal/runtime ./internal/server -run 'Test(DSH|NiwariDSH)PodmanIntegration' -v
```

Never commit credentials, real hostnames/IPs, or personal paths; use placeholders such as `niwari.example.ts.net`, `example` users, and `/home/you/...`.

## Pull requests

- Stay focused; explain motivation and behavior changes.
- Add/update tests for permissions, runtime/container config, transfer paths, and deployment approval.
- Update affected docs: [README.md](README.md), [docs/setup.md](docs/setup.md), [docs/configuration.md](docs/configuration.md), [docs/operations.md](docs/operations.md), [docs/security.md](docs/security.md), [docs/deploy.md](docs/deploy.md), [docs/migration.md](docs/migration.md), [docs/development.md](docs/development.md), [docs/niwac-secret-proxy.md](docs/niwac-secret-proxy.md), [deploy/README.md](deploy/README.md), or [deploy/niwamon/README.md](deploy/niwamon/README.md). Docs are English; UI translations live in `internal/server/i18n.go`.
- Run `make check` and relevant tests before opening a PR; keep changes unrelated to the PR out.

Report vulnerabilities privately per [SECURITY.md](SECURITY.md). By contributing, you license your work under [LICENSE](LICENSE) (MIT).
