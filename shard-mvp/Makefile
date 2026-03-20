.PHONY: help up down logs build seed migrate test test-unit test-integration lint clean ps

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

# === Infrastructure ===

up: ## Start all services (builds if needed)
	docker compose up --build

down: ## Stop all services and remove containers
	docker compose down

clean: ## Remove all containers, volumes, and images
	docker compose down -v --remove-orphans

ps: ## Show running containers
	docker compose ps

logs: ## Tail logs from all services (ctrl-c to stop)
	docker compose logs -f

logs-backend: ## Tail backend logs only
	docker compose logs -f backend

logs-db: ## Tail postgres logs only
	docker compose logs -f db

# === Development ===

build: ## Build all containers without starting
	docker compose build

restart: ## Restart all services (preserves data)
	docker compose restart

# === Database ===

migrate: ## Migrations run automatically on backend startup (no manual step needed). Use after SHARD_AUTO_MIGRATE=false to force migrations.
	@echo "Migrations run automatically when backend starts with SHARD_AUTO_MIGRATE=true"

seed: ## Seed the database with development data
	docker compose exec backend shard-seed

seed-local: ## Seed using local Go (requires Go installed and services running)
	cd backend && go run ./cmd/seed

psql: ## Connect to postgres via docker
	docker compose exec db psql -U shard -d shard

redis-cli: ## Open redis-cli in the redis container
	docker compose exec redis redis-cli

# === Testing ===

test: test-unit ## Run backend unit tests (default)

test-unit: ## Run backend unit tests
	docker compose exec backend go test -v ./internal/...

test-integration: ## Run integration tests (requires running services)
	docker compose exec backend go test -v -tags=integration ./...

# Unit test targets for specific packages
test-crypto: ## Run crypto package tests
	docker compose exec backend go test -v ./internal/crypto/...

test-auth: ## Run auth package tests
	docker compose exec backend go test -v ./internal/auth/...

test-rbac: ## Run RBAC package tests
	docker compose exec backend go test -v ./internal/rbac/...

test-secrets: ## Run secrets package tests
	docker compose exec backend go test -v ./internal/secrets/...

test-orgs: ## Run orgs package tests
	docker compose exec backend go test -v ./internal/orgs/...

test-projects: ## Run projects package tests
	docker compose exec backend go test -v ./internal/projects/...

test-environments: ## Run environments package tests
	docker compose exec backend go test -v ./internal/environments/...

test-tokens: ## Run tokens package tests
	docker compose exec backend go test -v ./internal/tokens/...

test-audit: ## Run audit package tests
	docker compose exec backend go test -v ./internal/audit/...

# Run all internal package tests
test-all: ## Run all backend unit tests
	docker compose exec backend go test -v ./internal/...

# === Code Quality ===

lint: ## Run go vet
	docker compose exec backend sh -c "go vet ./... && echo 'vet passed'"

lint-specific: ## Run vet on specific packages
	docker compose exec backend sh -c "go vet ./internal/... && echo 'vet passed'"

fmt: ## Format Go code
	docker compose exec backend sh -c "gofmt -s -w /app/internal /app/cmd"

fmt-check: ## Check formatting without modifying
	docker compose exec backend sh -c "gofmt -d /app/internal /app/cmd"

# === Frontend ===

frontend-install: ## Install frontend dependencies
	docker compose exec frontend npm install

frontend-test: ## Run frontend tests
	docker compose exec frontend npm run build

# === Health Checks ===

health: ## Check health of all services
	@echo "=== Backend ===" && curl -s http://localhost:8080/healthz || echo "backend down"
	@echo "=== PostgreSQL ===" && docker compose exec -T db pg_isready -U shard -d shard && echo "postgres up"
	@echo "=== Redis ===" && docker compose exec -T redis redis-cli ping

# === Reset ===

reset: down clean ## Stop everything and remove all data (DESTRUCTIVE)

reset-seed: down clean up seed ## Full reset and reseed (DESTRUCTIVE)

# === Local Development (no Docker) ===
# Prerequisites: Go 1.23+, PostgreSQL 16+, Redis 7+

test-local: ## Run tests using local Go (requires services running)
	cd backend && go test -v ./internal/...

test-local-crypto: ## Run crypto tests using local Go
	cd backend && go test -v ./internal/crypto/...

test-local-rbac: ## Run RBAC tests using local Go
	cd backend && go test -v ./internal/rbac/...

lint-local: ## Run lint using local Go
	cd backend && go vet ./...

fmt-local: ## Format code using local Go
	cd backend && gofmt -s -w .

build-local: ## Build backend using local Go
	cd backend && go build -o bin/api ./cmd/api && go build -o bin/seed ./cmd/seed

# === CI Simulation ===
# These targets simulate what CI will run

ci-test: ## Simulate CI test run
	docker compose exec backend go test -race ./internal/...

ci-lint: ## Simulate CI lint run
	docker compose exec backend golangci-lint run ./...

.PHONY: help up down logs build seed migrate test test-unit test-integration test-crypto test-auth test-rbac test-secrets test-orgs test-projects test-environments test-tokens test-audit test-all lint lint-specific fmt fmt-check health reset reset-seed test-local test-local-crypto test-local-rbac lint-local fmt-local build-local ci-test ci-lint
