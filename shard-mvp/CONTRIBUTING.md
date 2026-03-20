# Contributing to SHARD

Thank you for contributing to SHARD. This document outlines the process for contributing code, documentation, and bug fixes.

## Getting Started

### Prerequisites

- **Go 1.23+** — for backend development
- **Node.js 22+** — for frontend development
- **Docker with Compose** — for local infrastructure and testing
- **PostgreSQL 16+** — only needed if running backend outside Docker
- **Redis 7+** — only needed if running backend outside Docker

### Initial Setup

```bash
# Clone the repository
git clone <repository-url>
cd shard

# Bootstrap environment files and generate keys
./scripts/bootstrap-env.sh

# Start all services
make up

# Seed development data
make seed

# Verify everything is running
make health
```

## Repository Structure

```
shard-mvp/
|- backend/          # Go API server
|   |- cmd/api/     # Server entrypoint
|   |- cmd/seed/    # Development seed
|   |- internal/    # Business logic (auth, crypto, rbac, secrets, etc.)
|   |- migrations/  # SQL schema migrations
|   |- queries/     # sqlc query definitions
|   |- .golangci.yml # Linting configuration
|- frontend/        # React + TypeScript UI
|   |- src/
|   |   |- api/     # Typed API client
|   |   |- pages/   # Route components
|   |   |- components/ # Reusable UI
|   |   |- features/ # Auth, layout, secrets UI
|   |- eslint.config.js
|- cli/            # Future CLI tool (scaffold only in MVP)
|- docs/           # Architecture and product docs
|- infra/docker/   # Container definitions
|- scripts/        # Developer helper scripts
|- docker-compose.yml
|- Makefile
```

## Development Workflow

### Backend

```bash
# Run unit tests
cd backend && go test -v ./internal/...

# Run linting
golangci-lint run ./...

# Run integration tests (requires docker compose)
cd .. && ./scripts/run-integration-tests.sh
```

### Frontend

```bash
cd frontend

# Install dependencies
npm install

# Type check
npx tsc --noEmit

# Lint
npm run lint

# Build
npm run build
```

### Running the Full Stack

```bash
# Start everything
make up

# View logs
make logs

# Stop everything
make down

# Full reset (destroys data)
make clean && make up
```

## Code Conventions

### Go

- Run `gofmt` before committing. The `.golangci.yml` enforces formatting, vet, and static analysis.
- All exported types and functions must have doc comments.
- Error messages must be actionable and must not leak sensitive values (tokens, keys, passwords).
- Use `errors.Wrap` or `fmt.Errorf` with `%w` for error chaining.
- Never log secret plaintext values. Use structured logging with `internal/logger`.

### TypeScript / React

- Run ESLint before committing.
- Use named exports; avoid default exports for utilities.
- Keep components small and focused. Extract logic into hooks.
- API response types belong in `src/types/api.ts`.

### SQL Migrations

- Migrations are sequential: `NNN_description.sql` where NNN is a zero-padded number.
- Migrations run automatically on backend startup when `SHARD_AUTO_MIGRATE=true`.
- Never drop columns in the same migration that stops using them.
- Adding nullable columns or new tables is preferred over altering existing columns.

## Testing Requirements

| Layer | Tool | Requirement |
|-------|------|------------|
| Go unit tests | `go test` | Required for auth, crypto, RBAC, and secrets packages |
| Go integration tests | `go test -tags=integration` | Required for DB migrations and multi-package flows |
| TypeScript type check | `tsc --noEmit` | Required for frontend |
| ESLint | `eslint` | Required for frontend |
| golangci-lint | `golangci-lint` | Required for backend |

## Pull Request Process

### Before Opening a PR

1. Ensure all tests pass locally.
2. Ensure `golangci-lint run` passes on the backend.
3. Ensure `npm run lint` and `npm run build` pass on the frontend.
4. Update documentation if you've changed behavior or added features.
5. Keep PRs focused. A PR should do one thing.

### PR Description

Every PR must include:

- **What** — a brief description of the change
- **Why** — the motivation or problem being solved
- **How** — (if non-obvious) the approach taken
- **Testing** — how you verified the change works

### Review Standards

- Code that handles authentication, authorization, encryption, or secrets requires at least one approving review.
- No secret values, credentials, or keys in any file tracked by git.
- No disabling of linting rules without explicit justification.

## Commit Messages

Use clear, descriptive commit messages:

```
auth: add refresh token rotation with family tracking

RotateRefreshToken now creates a new token, stores it, and revokes
the old one in a single transaction. Family ID enables detection
of token chain reuse attacks.

Fixes #123
```

## Bug Reports

Open issues for bugs with:

- Steps to reproduce
- Expected behavior
- Actual behavior
- Go/Node version, OS, deployment method
- Any relevant log output (with sensitive values redacted)

## Feature Requests

Open issues for feature requests with:

- The problem you're solving
- The proposed solution
- Any constraints or considerations

Label the issue appropriately.

## Code of Conduct

Be respectful. Disagreement is fine; disrespect is not. Keep discussions technical and focused on the problem at hand.
