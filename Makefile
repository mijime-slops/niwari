GO ?= go
QUINT ?= npx --yes @informalsystems/quint

.PHONY: build test test-race vet spec-check spec-test spec-run spec-verify clean

build:
	$(GO) build -o bin/niwari ./cmd/niwari

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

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
