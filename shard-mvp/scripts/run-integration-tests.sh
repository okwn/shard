#!/usr/bin/env bash
# run-integration-tests.sh
# Spins up postgres and redis via docker compose, runs integration tests, tears down.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"

# Ensure we're in the shard-mvp directory
cd "$ROOT_DIR"

cleanup() {
  echo "==> Tearing down test infrastructure..."
  docker compose -f docker-compose.yml -p shard-test down -v --remove-orphans 2>/dev/null || true
}

trap cleanup EXIT

echo "==> Starting test infrastructure (postgres + redis)..."
docker compose -f docker-compose.yml -p shard-test up -d db redis

echo "==> Waiting for postgres to be ready..."
for i in $(seq 1 30); do
  if docker compose -f docker-compose.yml -p shard-test exec -T db pg_isready -U shard -d shard >/dev/null 2>&1; then
    echo "==> Postgres ready"
    break
  fi
  if [ $i -eq 30 ]; then
    echo "==> Postgres did not become ready in time"
    exit 1
  fi
  sleep 1
done

echo "==> Waiting for redis to be ready..."
for i in $(seq 1 10); do
  if docker compose -f docker-compose.yml -p shard-test exec -T redis redis-cli ping >/dev/null 2>&1; then
    echo "==> Redis ready"
    break
  fi
  if [ $i -eq 10 ]; then
    echo "==> Redis did not become ready in time"
    exit 1
  fi
  sleep 1
done

# Set env vars for tests
export SHARD_DATABASE_URL="postgres://shard:shard_dev_password@localhost:5432/shard?sslmode=disable"
export SHARD_REDIS_ADDR="localhost:6379"

# Generate keys
ENCRYPT_KEY=$(openssl rand -base64 32)
JWT_KEY=$(openssl rand -base64 32)
export SHARD_ENCRYPTION_KEY_B64="$ENCRYPT_KEY"
export SHARD_JWT_SIGNING_KEY_B64="$JWT_KEY"
export SHARD_PASSWORD_PEPPER="test-pepper-for-integration"
export SHARD_JWT_ISSUER="shard-test"

echo "==> Running backend tests..."
cd backend
go test -v -tags=integration ./internal/...

echo "==> All tests passed."
