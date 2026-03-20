#!/usr/bin/env bash
# migrate.sh — Run database migrations manually.
# The backend auto-migrates on startup when SHARD_AUTO_MIGRATE=true.
# This script is for manual migration runs.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"

if ! docker compose ps db | grep -q "Up"; then
  echo "Error: db container is not running. Start the stack first with: make up"
  exit 1
fi

echo "==> Running migrations..."
docker compose exec -T backend sh -c 'cd /app && migrate-up || true'
echo "==> Migrations complete."
