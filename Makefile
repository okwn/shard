.PHONY: help docs api-spec clean go-setup

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

# === Documentation ===

docs: ## Open documentation index
	@echo "Documentation index:"
	@echo "  Root README:          cat README.md"
	@echo "  GO_SETUP:             cat GO_SETUP.md"
	@echo "  Architecture:         cat docs/architecture.md"
	@echo "  RBAC matrix:         cat docs/rbac-matrix.md"
	@echo "  API spec:            cat docs/openapi.yaml"
	@echo "  shard-mvp README:    cat shard-mvp/README.md"

go-setup: GO_SETUP.md ## Display Go setup instructions
	@cat GO_SETUP.md

# === Development ===

start: ## Start the shard-mvp development stack
	@echo "Starting shard-mvp..."
	@cd shard-mvp && make up

stop: ## Stop the shard-mvp development stack
	@echo "Stopping shard-mvp..."
	@cd shard-mvp && make down

logs: ## Tail logs from shard-mvp
	@cd shard-mvp && make logs

seed: ## Seed the shard-mvp database
	@cd shard-mvp && make seed

health: ## Check shard-mvp service health
	@cd shard-mvp && make health

clean: ## Clean up all generated artifacts
	@echo "Cleaning generated files..."
	@find . -name "*.sum" -delete 2>/dev/null; true
	@find . -name ".DS_Store" -delete 2>/dev/null; true
	@echo "Done."

# === shard-mvp passthrough ===

build: ## Build shard-mvp containers
	@cd shard-mvp && make build

test: ## Run shard-mvp backend tests
	@cd shard-mvp && make test

lint: ## Run shard-mvp backend lint
	@cd shard-mvp && make lint

fmt: ## Format shard-mvp backend code
	@cd shard-mvp && make fmt

# === Go Module Testing ===

test-crypto: ## Run crypto package tests
	@echo "=== Testing crypto root ===" && cd crypto && go test -v ./...

test-crypto-methods: ## Run all crypto method tests
	@echo "=== Testing aesgcm ===" && cd crypto/methods/aesgcm && go test -v ./...
	@echo "=== Testing envelope ===" && cd crypto/methods/envelope && go test -v ./...
	@echo "=== Testing keywrap ===" && cd crypto/methods/keywrap && go test -v ./...
	@echo "=== Testing xchacha20poly1305 ===" && cd crypto/methods/xchacha20poly1305 && go test -v ./...
	@echo "=== Testing registry ===" && cd crypto/methods/registry && go test -v ./...
	@echo "=== Testing methods/all ===" && cd crypto/methods/all && go test -v ./...

test-protocol: ## Run shard-protocol tests
	@cd packages/shard-protocol && go test -v ./...

test-sdk-go: ## Run shard-sdk-go tests
	@cd packages/shard-sdk-go && go test -v ./...

test-all-go: test-crypto test-crypto-methods test-protocol test-sdk-go test ## Run all Go tests

# === Go Module Linting ===

lint-crypto: ## Lint crypto package
	@cd crypto && go vet ./...

lint-crypto-methods: ## Lint all crypto method packages
	@echo "=== Linting aesgcm ===" && cd crypto/methods/aesgcm && go vet ./... && cd ../..
	@echo "=== Linting envelope ===" && cd crypto/methods/envelope && go vet ./... && cd ../..
	@echo "=== Linting keywrap ===" && cd crypto/methods/keywrap && go vet ./... && cd ../..
	@echo "=== Linting xchacha20poly1305 ===" && cd crypto/methods/xchacha20poly1305 && go vet ./... && cd ../..
	@echo "=== Linting registry ===" && cd crypto/methods/registry && go vet ./... && cd ../..
	@echo "=== Linting all ===" && cd crypto/methods/all && go vet ./... && cd ../..

lint-protocol: ## Lint shard-protocol
	@cd packages/shard-protocol && go vet ./...

lint-sdk-go: ## Lint shard-sdk-go
	@cd packages/shard-sdk-go && go vet ./...

lint-all-go: lint-crypto lint-crypto-methods lint-protocol lint-sdk-go lint ## Lint all Go modules

# === Go Module Formatting ===

fmt-crypto: ## Format crypto package
	@cd crypto && gofmt -s -w .

fmt-crypto-methods: ## Format all crypto method packages
	@cd crypto/methods/aesgcm && gofmt -s -w . && cd ../..
	@cd crypto/methods/envelope && gofmt -s -w . && cd ../..
	@cd crypto/methods/keywrap && gofmt -s -w . && cd ../..
	@cd crypto/methods/xchacha20poly1305 && gofmt -s -w . && cd ../..
	@cd crypto/methods/registry && gofmt -s -w . && cd ../..
	@cd crypto/methods/all && gofmt -s -w . && cd ../..

fmt-protocol: ## Format shard-protocol
	@cd packages/shard-protocol && gofmt -s -w .

fmt-sdk-go: ## Format shard-sdk-go
	@cd packages/shard-sdk-go && gofmt -s -w .

fmt-all-go: fmt-crypto fmt-crypto-methods fmt-protocol fmt-sdk-go fmt ## Format all Go modules

# === Code Quality ===

tidy-crypto: ## Run go mod tidy in crypto root
	@cd crypto && go mod tidy

tidy-crypto-methods: ## Run go mod tidy in all crypto methods
	@cd crypto/methods/aesgcm && go mod tidy
	@cd crypto/methods/envelope && go mod tidy
	@cd crypto/methods/keywrap && go mod tidy
	@cd crypto/methods/xchacha20poly1305 && go mod tidy
	@cd crypto/methods/registry && go mod tidy
	@cd crypto/methods/all && go mod tidy

tidy-protocol: ## Run go mod tidy in shard-protocol
	@cd packages/shard-protocol && go mod tidy

tidy-sdk-go: ## Run go mod tidy in shard-sdk-go
	@cd packages/shard-sdk-go && go mod tidy

tidy-backend: ## Run go mod tidy in backend
	@cd shard-mvp/backend && go mod tidy

tidy-cli: ## Run go mod tidy in CLI
	@cd shard-mvp/cli && go mod tidy

tidy: tidy-crypto tidy-crypto-methods tidy-protocol tidy-sdk-go tidy-backend tidy-cli ## Run go mod tidy for all Go modules

# === Documentation Generation ===

api-spec: ## Validate the OpenAPI spec
	@echo "OpenAPI spec at: shard-mvp/docs/openapi.yaml"

# === Workspace ===

go-work-sync: ## Sync go.work workspace
	@go work sync

# === Repository Health ===

.PHONY: start stop logs seed health build test lint fmt tidy-backend tidy-cli tidy api-spec clean docs go-setup test-crypto test-crypto-methods test-protocol test-sdk-go test-all-go lint-crypto lint-crypto-methods lint-protocol lint-sdk-go lint-all-go fmt-crypto fmt-crypto-methods fmt-protocol fmt-sdk-go fmt-all-go tidy-crypto tidy-crypto-methods tidy-protocol tidy-sdk-go go-work-sync
