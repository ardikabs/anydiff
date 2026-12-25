# Makefile for anydiff
# ============================================================================

# ============================================================================
# Configuration
# ============================================================================

BINARY_NAME := anydiff
VERSION ?= dev
VERSION_CLEAN := $(patsubst v%,%,$(VERSION))
COMMIT_HASH := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")

# Multi-platform static build configuration
PLATFORMS := darwin/amd64 darwin/arm64 linux/amd64 linux/arm64
DIST_DIR := dist/$(BINARY_NAME)/$(VERSION)

# Go configuration
GOCMD ?= go
GOBIN ?= $(shell $(GOCMD) env GOPATH)/bin
LDFLAGS := -ldflags "-s -w -X github.com/ardikabs/anydiff/pkg/model.AnalyzerVersion=$(VERSION_CLEAN)"
GOLANGCI_VERSION ?= 2.13.2

# Test & coverage configuration
COVERAGE_DIR ?= .coverage
COVERAGE_PROFILE ?= $(COVERAGE_DIR)/coverage.out
COVERAGE_HTML ?= $(COVERAGE_DIR)/coverage.html
COVERAGE_THRESHOLD ?= 75
TEST_PKGS ?= ./...

# Colors for output
CYAN := \033[36m
GREEN := \033[32m
YELLOW := \033[33m
RED := \033[31m
RESET := \033[0m

# ============================================================================
# Default target
# ============================================================================

.DEFAULT_GOAL := help

.PHONY: all
all: fmt vet test build ## Format, vet, test, and build static binary.

# ============================================================================
##@ General
# ============================================================================

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\n$(CYAN)Usage:$(RESET)\n  make $(GREEN)<target>$(RESET)\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  $(GREEN)%-20s$(RESET) %s\n", $$1, $$2 } /^##@/ { printf "\n$(CYAN)%s$(RESET)\n", substr($$0, 5) }' $(MAKEFILE_LIST)

# ============================================================================
##@ Development
# ============================================================================

.PHONY: fmt
fmt: ## Run go fmt across all packages.
	$(GOCMD) fmt ./...

.PHONY: vet
vet: ## Run go vet across all packages.
	$(GOCMD) vet ./...

bin/golangci-lint: bin/golangci-lint-$(GOLANGCI_VERSION)
	@ln -sf golangci-lint-$(GOLANGCI_VERSION) bin/golangci-lint

bin/golangci-lint-$(GOLANGCI_VERSION):
	@mkdir -p bin
	curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/main/install.sh | sh -s -- -b bin v$(GOLANGCI_VERSION)
	@mv bin/golangci-lint "$@"

.PHONY: lint
lint: bin/golangci-lint ## Run golangci-lint (installs locally to bin/ if missing).
	@echo "$(CYAN)Linting code...$(RESET)"
	@bin/golangci-lint run

.PHONY: tidy
tidy: ## Run go mod tidy.
	$(GOCMD) mod tidy

.PHONY: verify
verify: fmt vet ## Verify code formatting, vet, and clean git status.
	@if [ -n "$$(git status --porcelain)" ]; then \
		echo "$(RED)Error: Working directory is dirty after fmt$(RESET)"; \
		git status --porcelain; \
		exit 1; \
	fi

# ============================================================================
##@ Testing
# ============================================================================

.PHONY: test
test: test-unit ## Run unit tests with race detector and coverage threshold check.
	@echo ""
	@echo "$(CYAN)Coverage Summary:$(RESET)"
	@$(GOCMD) tool cover -func=$(COVERAGE_PROFILE) | tail -1
	@echo ""
	@echo "$(GREEN)Coverage report saved to: $(COVERAGE_PROFILE)$(RESET)"
	@echo "$(CYAN)Checking coverage threshold ($(COVERAGE_THRESHOLD)%)...$(RESET)"
	@COVERAGE=$$($(GOCMD) tool cover -func=$(COVERAGE_PROFILE) | tail -1 | awk '{print $$3}' | sed 's/%//'); \
	if [ $$(echo "$$COVERAGE < $(COVERAGE_THRESHOLD)" | bc -l) -eq 1 ]; then \
		echo "$(RED)Coverage $$COVERAGE% is below threshold $(COVERAGE_THRESHOLD)%$(RESET)"; \
		exit 1; \
	else \
		echo "$(GREEN)Coverage $$COVERAGE% meets threshold $(COVERAGE_THRESHOLD)%$(RESET)"; \
	fi

.PHONY: test-unit
test-unit: $(COVERAGE_DIR) ## Run unit tests with race detector and coverage profile.
	@echo "$(CYAN)Running unit tests...$(RESET)"
	@$(GOCMD) test $(TEST_PKGS) \
		-race \
		-cover \
		-coverprofile=$(COVERAGE_PROFILE) \
		-covermode=atomic \
		-count=1

.PHONY: test-pkg
test-pkg: $(COVERAGE_DIR) ## Run tests for a specific package. Usage: make test-pkg PKG=./internal/pipeline/...
	@if [ -z "$(PKG)" ]; then \
		echo "$(RED)Error: PKG is required. Usage: make test-pkg PKG=./internal/pipeline/...$(RESET)"; \
		exit 1; \
	fi
	@echo "$(CYAN)Running tests for $(PKG)...$(RESET)"
	@$(GOCMD) test $(PKG) -v -race -count=1 -coverprofile=$(COVERAGE_DIR)/pkg-coverage.out
	@$(GOCMD) tool cover -func=$(COVERAGE_DIR)/pkg-coverage.out | tail -1

.PHONY: test-golden
test-golden: ## Run golden fixture and SHA-256 determinism tests across all adapters.
	@echo "$(CYAN)Running golden fixture & determinism tests...$(RESET)"
	@$(GOCMD) test ./internal/adapters/terraform ./internal/adapters/kubernetes ./internal/adapters/repo -run TestGoldenFixturesAndSHA256Determinism -v -count=1

.PHONY: update-golden
update-golden: ## Regenerate golden files across all adapters (testdata/*/golden/).
	@echo "$(YELLOW)Updating golden files across all adapters...$(RESET)"
	@$(GOCMD) test ./internal/adapters/terraform ./internal/adapters/kubernetes ./internal/adapters/repo -run TestGoldenFixturesAndSHA256Determinism -update -v -count=1
	@echo "$(GREEN)Golden files updated$(RESET)"

.PHONY: bench
bench: ## Run 50 MB synthetic plan performance benchmarks.
	@echo "$(CYAN)Running 50 MB plan benchmarks...$(RESET)"
	@$(GOCMD) test -run=^$$ -bench='BenchmarkTerraform50MBPlan|BenchmarkPipeline50MBPlan' -benchmem ./internal/adapters/terraform ./internal/pipeline

.PHONY: cover-html
cover-html: test-unit ## Generate HTML coverage report.
	@$(GOCMD) tool cover -html=$(COVERAGE_PROFILE) -o $(COVERAGE_HTML)
	@echo "$(GREEN)HTML coverage report generated: $(COVERAGE_HTML)$(RESET)"

$(COVERAGE_DIR):
	@mkdir -p $(COVERAGE_DIR)

.PHONY: clean-coverage
clean-coverage: ## Clean coverage files.
	@rm -rf $(COVERAGE_DIR)
	@echo "$(GREEN)Coverage files cleaned$(RESET)"

# ============================================================================
##@ Build
# ============================================================================

.PHONY: build
build: fmt vet ## Build static anydiff binary into bin/anydiff.
	@echo "$(CYAN)Building $(BINARY_NAME) (version=$(VERSION), commit=$(COMMIT_HASH))...$(RESET)"
	@mkdir -p bin
	CGO_ENABLED=0 $(GOCMD) build $(LDFLAGS) -o bin/$(BINARY_NAME) ./cmd/anydiff
	@echo "$(GREEN)Binary built: bin/$(BINARY_NAME)$(RESET)"

.PHONY: build-dist
build-dist: fmt vet ## Cross-compile static binaries for darwin/linux (amd64/arm64) into dist/.
	@echo "$(CYAN)Building release binaries into $(DIST_DIR)...$(RESET)"
	@rm -rf $(DIST_DIR)
	@mkdir -p $(DIST_DIR)
	@for platform in $(PLATFORMS); do \
		GOOS=$${platform%/*}; \
		GOARCH=$${platform#*/}; \
		OUT="$(DIST_DIR)/$(BINARY_NAME)-$${GOOS}-$${GOARCH}"; \
		echo "  -> $${OUT}"; \
		CGO_ENABLED=0 GOOS=$${GOOS} GOARCH=$${GOARCH} $(GOCMD) build $(LDFLAGS) -o "$${OUT}" ./cmd/anydiff || exit 1; \
	done
	@if command -v shasum >/dev/null 2>&1; then \
		(cd $(DIST_DIR) && shasum -a 256 $(BINARY_NAME)-* > checksums.txt); \
	elif command -v sha256sum >/dev/null 2>&1; then \
		(cd $(DIST_DIR) && sha256sum $(BINARY_NAME)-* > checksums.txt); \
	fi
	@echo "$(GREEN)Release binaries built in $(DIST_DIR)$(RESET)"

.PHONY: install
install: build ## Install anydiff binary to $(GOBIN).
	@mkdir -p $(GOBIN)
	@cp bin/$(BINARY_NAME) $(GOBIN)/$(BINARY_NAME)
	@echo "$(GREEN)Installed $(GOBIN)/$(BINARY_NAME)$(RESET)"

.PHONY: clean
clean: clean-coverage ## Clean build, dist, and coverage artifacts.
	@rm -rf bin/ dist/
	@echo "$(GREEN)Build artifacts cleaned$(RESET)"

# ============================================================================
##@ Documentation
# ============================================================================

DOCS_SITE_DIR := website
MKDOCS_IMAGE ?= squidfunk/mkdocs-material:9.6.14
CONTAINER_ENGINE ?= docker
DOCS_PORT ?= 8000

.PHONY: docs-build
docs-build: ## Build the MkDocs site inside $(MKDOCS_IMAGE) into website/site/.
	@$(CONTAINER_ENGINE) run --rm \
		-v "$(CURDIR)/$(DOCS_SITE_DIR):/docs" \
		$(MKDOCS_IMAGE) build --strict

.PHONY: docs-serve
docs-serve: ## Serve the MkDocs site locally inside $(MKDOCS_IMAGE) on port $(DOCS_PORT).
	@$(CONTAINER_ENGINE) run --rm -it \
		-p $(DOCS_PORT):8000 \
		-v "$(CURDIR)/$(DOCS_SITE_DIR):/docs" \
		$(MKDOCS_IMAGE) serve -a 0.0.0.0:8000
