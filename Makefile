BINARY  := jarsight
PKG     := ./cmd/jarsight
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

.PHONY: all build test vet lint fmt tidy notices notices-check docs vulncheck check snapshot clean

all: check build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) $(PKG)

test:
	go test -race ./...

vet:
	go vet ./...

lint:
	golangci-lint run

fmt:
	golangci-lint fmt

tidy:
	go mod tidy

# THIRD_PARTY_NOTICES.md must list the license of every linked module.
notices:
	go run ./tools/third-party-notices

notices-check:
	go run ./tools/third-party-notices -check

# site/docs/ is generated from the rule catalog and the flags; tests fail
# when it is out of date.
docs:
	go run ./tools/gen-docs

# Known vulnerabilities in reachable code (needs network; also run in CI).
vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...

check: vet lint test notices-check

# Local release dry run with GoReleaser; builds every platform into dist/.
snapshot:
	goreleaser release --snapshot --clean

clean:
	rm -f $(BINARY)
	rm -rf dist/
