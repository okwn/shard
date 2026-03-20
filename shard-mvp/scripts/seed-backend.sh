#!/usr/bin/env bash
# seed-backend.sh — Seed the database with development data.
# Run after `make up` to populate the database.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"

if ! docker compose ps backend | grep -q "Up"; then
  echo "Error: backend container is not running. Start the stack first with: make up"
  exit 1
fi

echo "==> Seeding database..."
docker compose exec -T backend shard-seed
echo "==> Seed complete."
echo ""
echo "   Login with:"
echo "   Email:    owner@example.com"
echo "   Password: ChangeThisPassword123!"
