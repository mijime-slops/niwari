# Contributing to Niwari

Thanks for considering a contribution. Niwari is a small single-host Go
gateway; changes should stay consistent with its boundaries: tailnet-only
deployment, per-user/per-service containers, explicit permissions, and human
approval for production deployment.

## Development setup

- Linux
- Go 1.26+ (the repository pins tool versions in `.mise.toml`; run `mise install` if you use mise)
- Podman for optional integration tests
- `golangci-lint` and `lefthook` (installed by `mise install`)

```bash
make build       # builds static bin/niwari, bin/niwac, and bin/unitgate
make hooks       # optional: installs pre-commit/pre-push Git hooks
make test        # go test ./...
make lint        # golangci-lint run ./...
make check       # lint + test
```

Useful checks while developing:

```bash
go vet ./...
go test -race ./...
make fmt
```

Podman integration tests are opt-in and require local images:

```bash
NIWARI_PODMAN_INTEGRATION=1 go test ./internal/runtime ./internal/server -run 'Test(Podman|NiwariPodman)Integration' -v
NIWARI_DSH_PODMAN_INTEGRATION=1 go test ./internal/runtime ./internal/server -run 'Test(DSH|NiwariDSH)PodmanIntegration' -v
```

Do not commit real credentials, hostnames, IP addresses, or personal paths.
Use placeholders such as `niwari.example.ts.net`, `example` usernames, and
`/home/you/...` in documentation and examples.

## Pull requests

- Keep changes focused and explain the motivation and behavior change.
- Add or update tests for behavior changes, especially around permissions,
  container/runtime configuration, transfer paths, and deployment approval.
- Update the documentation when user-visible behavior, configuration, or
  operational steps change. Start at [README.md](README.md), and update the
  focused file under [docs/](docs/) ([setup](docs/setup.md),
  [configuration](docs/configuration.md), [operations](docs/operations.md),
  [security](docs/security.md), [deploy](docs/deploy.md),
  [development](docs/development.md), or
  [niwac-secret-proxy](docs/niwac-secret-proxy.md)), plus
  [deploy/README.md](deploy/README.md) or
  [deploy/unitgate/README.md](deploy/unitgate/README.md) when deployment
  assets change. Documentation is maintained in English; UI translations live
  in `internal/server/i18n.go` and are separate. Keep development commands and
  test instructions in sync with [docs/development.md](docs/development.md).
- Run `make check` and the relevant tests before opening a pull request.
- Do not include unrelated refactors or generated artifacts.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md),
not in a public issue or pull request.

## License

By contributing, you agree that your contributions are licensed under the MIT
License in [LICENSE](LICENSE).
