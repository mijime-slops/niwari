GO ?= go
GOLANGCI_LINT ?= golangci-lint
LEFTHOOK ?= lefthook
QUINT ?= npx --yes @informalsystems/quint

.PHONY: build test test-race vet lint fmt tidy tidy-check check hooks e2e spec-check spec-test spec-run spec-verify clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/niwari ./cmd/niwari
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/niwari-cli ./cmd/niwari-cli
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/niwac ./cmd/niwac
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/niwamon ./cmd/niwamon
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/image-update ./cmd/image-update
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/otari-model-sync ./cmd/otari-model-sync

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

lint:
	$(GOLANGCI_LINT) run ./...

fmt:
	$(GOLANGCI_LINT) fmt ./...

tidy:
	$(GO) mod tidy

tidy-check:
	$(GO) mod tidy -diff

check: lint test

# Install the lefthook Git hooks configured in lefthook.yml.
hooks:
	$(LEFTHOOK) install

# Live end-to-end checks against a deployed gateway. Skipped unless
# NIWARI_E2E_BASE_URL is set; see README.md for the other variables.
e2e:
	$(GO) test ./e2e -count=1 -v

spec-check:
	$(QUINT) typecheck spec/auth.qnt
	$(QUINT) typecheck spec/instances.qnt

spec-test:
	$(QUINT) test spec/auth.qnt
	$(QUINT) test spec/instances.qnt

spec-run:
	$(QUINT) run spec/auth.qnt --max-samples=5000 --max-steps=15
	$(QUINT) run spec/instances.qnt --max-samples=5000 --max-steps=20

spec-verify:
	$(QUINT) verify spec/auth.qnt --max-steps=8
	$(QUINT) verify spec/instances.qnt --max-steps=10

clean:
	rm -rf bin _apalache-out
