GO ?= go
BIN_DIR ?= bin
VERSION ?= $(shell git describe --tags --exact-match 2>/dev/null || echo v0.1.0)
BUILD_COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
VERSION_LDFLAGS := -X github.com/peakedshout/Nexxara-core/pkg/model.Version=$(VERSION) -X github.com/peakedshout/Nexxara-core/pkg/model.BuildCommit=$(BUILD_COMMIT) -X github.com/peakedshout/Nexxara-core/pkg/model.BuildDate=$(BUILD_DATE)
LDFLAGS ?= -s -w $(VERSION_LDFLAGS)

SEED_TAGS := no_xray no_nxrpc
CORE_TAGS := no_xray no_nxrpc no_ssh no_cluster no_graph no_admission no_forward no_proxy

.PHONY: all build build-seed build-core build-all release-bins release-dist test test-matrix bench cover vet lint check-quality vulncheck clean

all: build-all

# Default full Nexxara node binary (Layer 1+2 + Xray + nxrpc + SSH + Forward + Proxy + Cluster + Admission + Graph)
build:
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/nexxara ./cmd/nexxara

# Xray-less Cluster Seed/Signal/Relay + Native Forward/Proxy/SSH node binary
build-seed:
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -tags "$(SEED_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/nexxara-seed ./cmd/nexxara

# Minimal Layer 1+2 microkernel binary (zero extensions)
build-core:
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -tags "$(CORE_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/nexxara-core ./cmd/nexxara

build-all: build build-seed build-core
	@ls -lh $(BIN_DIR)/nexxara $(BIN_DIR)/nexxara-seed $(BIN_DIR)/nexxara-core

# Cross-platform release binaries (aligned with release-dist and deploy/install.{sh,ps1})
release-bins:
	@mkdir -p $(BIN_DIR)/release
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-linux-amd64 ./cmd/nexxara
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-linux-arm64 ./cmd/nexxara
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 $(GO) build -trimpath -tags "$(SEED_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-seed-linux-amd64 ./cmd/nexxara
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 $(GO) build -trimpath -tags "$(SEED_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-seed-linux-arm64 ./cmd/nexxara
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 $(GO) build -trimpath -tags "$(CORE_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-core-linux-amd64 ./cmd/nexxara
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 $(GO) build -trimpath -tags "$(CORE_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-core-linux-arm64 ./cmd/nexxara
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-darwin-arm64 ./cmd/nexxara
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-darwin-amd64 ./cmd/nexxara
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 $(GO) build -trimpath -tags "$(SEED_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-seed-darwin-arm64 ./cmd/nexxara
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 $(GO) build -trimpath -tags "$(SEED_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-seed-darwin-amd64 ./cmd/nexxara
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 $(GO) build -trimpath -tags "$(CORE_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-core-darwin-arm64 ./cmd/nexxara
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 $(GO) build -trimpath -tags "$(CORE_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-core-darwin-amd64 ./cmd/nexxara
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-windows-amd64.exe ./cmd/nexxara
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-windows-arm64.exe ./cmd/nexxara
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -tags "$(SEED_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-seed-windows-amd64.exe ./cmd/nexxara
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 $(GO) build -trimpath -tags "$(SEED_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-seed-windows-arm64.exe ./cmd/nexxara
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -tags "$(CORE_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-core-windows-amd64.exe ./cmd/nexxara
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 $(GO) build -trimpath -tags "$(CORE_TAGS)" -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/release/nexxara-core-windows-arm64.exe ./cmd/nexxara
	@ls -lh $(BIN_DIR)/release/

# Packaged release archives (.tar.gz / .zip) + SHA256SUMS matching deploy/install.sh and deploy/install.ps1
release-dist:
	@command -v zip >/dev/null 2>&1 || { echo "ERROR: 'zip' is required to package Windows release archives" >&2; exit 1; }
	@rm -rf $(BIN_DIR)/dist && mkdir -p $(BIN_DIR)/dist
	@set -eu; \
	pack_unix() { \
		bin="$$1"; tags="$$2"; goos="$$3"; goarch="$$4"; \
		stage="$(BIN_DIR)/dist/.stage-$${bin}-$${goos}-$${goarch}"; \
		mkdir -p "$$stage"; \
		CGO_ENABLED=0 GOOS="$$goos" GOARCH="$$goarch" $(GO) build -trimpath -tags "$$tags" -ldflags="$(LDFLAGS)" -o "$$stage/$$bin" ./cmd/nexxara; \
		cp LICENSE THIRD_PARTY_LICENSES.md "$$stage/"; \
		tar -C "$$stage" -czf "$(BIN_DIR)/dist/$${bin}-$(VERSION)-$${goos}-$${goarch}.tar.gz" "$$bin" LICENSE THIRD_PARTY_LICENSES.md; \
		rm -rf "$$stage"; \
	}; \
	pack_win() { \
		bin="$$1"; tags="$$2"; goarch="$$3"; \
		stage="$(BIN_DIR)/dist/.stage-$${bin}-windows-$${goarch}"; \
		mkdir -p "$$stage"; \
		CGO_ENABLED=0 GOOS=windows GOARCH="$$goarch" $(GO) build -trimpath -tags "$$tags" -ldflags="$(LDFLAGS)" -o "$$stage/$${bin}.exe" ./cmd/nexxara; \
		cp LICENSE THIRD_PARTY_LICENSES.md "$$stage/"; \
		(cd "$$stage" && zip -q "../$${bin}-$(VERSION)-windows-$${goarch}.zip" "$${bin}.exe" LICENSE THIRD_PARTY_LICENSES.md); \
		rm -rf "$$stage"; \
	}; \
	for os in linux darwin; do \
		for arch in amd64 arm64; do \
			pack_unix nexxara      ""             "$$os" "$$arch"; \
			pack_unix nexxara-seed "$(SEED_TAGS)" "$$os" "$$arch"; \
			pack_unix nexxara-core "$(CORE_TAGS)" "$$os" "$$arch"; \
		done; \
	done; \
	for arch in amd64 arm64; do \
		pack_win nexxara      ""             "$$arch"; \
		pack_win nexxara-seed "$(SEED_TAGS)" "$$arch"; \
		pack_win nexxara-core "$(CORE_TAGS)" "$$arch"; \
	done; \
	(cd $(BIN_DIR)/dist && sha256sum *.tar.gz *.zip > SHA256SUMS); \
	ls -lh $(BIN_DIR)/dist/

vet:
	$(GO) vet ./...

# Zero-dependency codebase hygiene & anti-spaghetti gate (gofmt, file size, English comments, no runtime Must* panics)
check-quality:
	@bash scripts/check-quality.sh

# Full static lint (runs golangci-lint if installed, plus go vet & check-quality)
lint: vet check-quality
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	else \
		echo "NOTE: golangci-lint not installed; ran go vet + check-quality."; \
	fi

# Binary CVE vulnerability scan via govulncheck
vulncheck: build
	@if command -v govulncheck >/dev/null 2>&1; then \
		govulncheck -mode=binary $(BIN_DIR)/nexxara; \
	else \
		echo "NOTE: govulncheck not installed (install: go install golang.org/x/vuln/cmd/govulncheck@latest)"; \
	fi

test:
	$(GO) test -race ./sdk ./pkg/kernel ./pkg/ext/... ./pkg/controlplane/... ./pkg/dataplane/... ./pkg/transport/... ./pkg/model ./pkg/misc/geodata ./pkg/misc/idgen ./pkg/misc/logger ./pkg/misc/xerror ./pkg/misc/ctxtool ./pkg/misc/protocol/cfcprotocol ./pkg/network/nxmsg ./pkg/network/nxrpc ./cmd/nexxara

# Full end-to-end scenario matrix (PKI + Federation + Logical/Native Xray + Multi-Hop + 3-Tier Auth + Examples Catalog)
test-matrix:
	$(GO) test -race -v ./sdk ./examples ./tests/e2e/...

# End-to-end data-plane throughput (Forward/Proxy/Xray over nxrpc), proxy sniff/route microbenchmarks, cluster CRDT scale, and API QPS
bench:
	$(GO) test -run='^$$' -bench=. -benchmem -benchtime=1s ./pkg/misc/geodata ./pkg/ext/proxy ./pkg/ext/cluster ./tests/e2e ./pkg/misc/logger

# Cross-package merged coverage profile across sdk + pkg/
cover:
	$(GO) test -coverpkg=./sdk,./pkg/kernel,./pkg/ext/...,./pkg/controlplane/...,./pkg/dataplane/...,./pkg/transport/...,./pkg/model,./pkg/misc/geodata,./pkg/misc/logger,./pkg/misc/xerror,./pkg/misc/idgen,./pkg/misc/ctxtool,./pkg/network/... -coverprofile=coverage.out ./sdk ./pkg/kernel ./pkg/ext/... ./pkg/controlplane/... ./pkg/dataplane/... ./pkg/transport/... ./pkg/model ./pkg/misc/geodata ./pkg/misc/logger ./pkg/misc/xerror ./pkg/misc/idgen ./pkg/misc/ctxtool ./pkg/network/nxmsg ./pkg/network/nxrpc ./cmd/nexxara ./tests/e2e/...
	@$(GO) tool cover -func=coverage.out | tail -n 1

clean:
	rm -rf $(BIN_DIR) coverage.out
