# Go Setup and Verification Guide

This document explains how to verify the Go code in the SHARD repository in a proper environment.

## Prerequisites

- **Go 1.23+** - Required for all modules in this repository
- **Docker** (optional) - For running tests inside containers
- **golangci-lint v1.62.0+** (optional) - For linting

## Repository Structure

The SHARD repository uses a Go workspace to manage multiple Go modules:

```
SHARD/
├── go.work                    # Workspace file
├── crypto/                    # Core crypto library
│   ├── crypto.go
│   ├── methods/
│   │   ├── aesgcm/           # AES-GCM implementation
│   │   ├── xchacha20poly1305/ # XChaCha20-Poly1305 implementation
│   │   ├── envelope/         # Envelope encryption
│   │   ├── keywrap/          # Key wrapping
│   │   ├── registry/         # Method registry
│   │   └── all/              # Combined methods
├── packages/
│   ├── shard-protocol/       # Protocol definitions
│   └── shard-sdk-go/          # Go SDK
└── shard-mvp/
    ├── backend/               # Backend API
    └── cli/                   # CLI tool
```

## Workspace Setup

The repository uses `go.work` for workspace management. When working with the modules, you must sync the workspace:

```bash
# Sync the workspace
go work sync

# Verify workspace status
go work edit -dryrun
```

## Running Tests

### All Go Modules (Root Makefile)

```bash
# Run all Go tests
make test-all-go

# Run crypto tests
make test-crypto

# Run crypto method tests
make test-crypto-methods

# Run shard-protocol tests
make test-protocol

# Run shard-sdk-go tests
make test-sdk-go
```

### Individual Modules

```bash
# Crypto root
cd crypto && go test -v ./...

# Crypto methods
cd crypto/methods/aesgcm && go test -v ./...
cd crypto/methods/xchacha20poly1305 && go test -v ./...
cd crypto/methods/envelope && go test -v ./...
cd crypto/methods/keywrap && go test -v ./...
cd crypto/methods/registry && go test -v ./...
cd crypto/methods/all && go test -v ./...

# Protocol
cd packages/shard-protocol && go test -v ./...

# SDK Go
cd packages/shard-sdk-go && go test -v ./...
```

## Running Linters

### All Go Modules

```bash
# Lint all Go modules
make lint-all-go

# Lint crypto
make lint-crypto

# Lint crypto methods
make lint-crypto-methods

# Lint shard-protocol
make lint-protocol

# Lint shard-sdk-go
make lint-sdk-go
```

### Individual Modules

```bash
# Install golangci-lint
go install github.com/golangci/golangci-lint/cmd/golangci-lint@v1.62.0

# Run linter
golangci-lint run ./...
```

## Running with Docker

If you prefer to run tests inside Docker containers:

```bash
# From shard-mvp directory
cd shard-mvp

# Start services
make up

# Run unit tests
make test-unit

# Run specific package tests
make test-crypto
make test-auth
make test-rbac
```

## Module Dependencies

The Go modules have the following dependency chain:

```
shard-protocol → crypto (local replace)
shard-sdk-go   → crypto (local replace)
shard-mvp/*    → crypto (local replace)
```

All `replace` directives are managed in `go.work`. When adding new modules, run `go work sync`.

## CI/CD

GitHub Actions workflows are provided:

- `.github/workflows/go-modules-ci.yml` - Tests all Go modules (crypto, shard-protocol, shard-sdk-go)
- `shard-mvp/.github/workflows/ci.yml` - Tests the backend and frontend

## Troubleshooting

### "module not found" errors

Ensure you're in the workspace context:

```bash
go work sync
```

### Replace directive issues

If modules can't find each other:

```bash
# Verify go.work contents
cat go.work

# Re-sync workspace
go work sync

# Use local development mode
go work use -r ./path/to/module
```

### Test failures

1. Ensure Go 1.23+ is installed
2. Sync workspace: `go work sync`
3. Download dependencies: `go mod download`
4. Clear module cache: `go clean -modcache`

## Verification Checklist

To verify the Go code is working correctly:

- [ ] `go work sync` completes without errors
- [ ] `go mod download` succeeds for all modules
- [ ] `go test ./...` passes for crypto root
- [ ] `go test ./...` passes for each crypto method
- [ ] `go test ./...` passes for shard-protocol
- [ ] `go test ./...` passes for shard-sdk-go
- [ ] `golangci-lint run ./...` passes (no errors)
- [ ] All replace directives are correct in `go.work`

## Environment Variables

Some tests may require environment variables. See `.env.example` for required variables in the shard-mvp backend.
