#!/usr/bin/env bash
# generate-keys.sh — Generate cryptographic keys for local development.
# Run this once before starting the stack for the first time.

set -euo pipefail

generate_key() {
  openssl rand -base64 32
}

echo "=== SHARD Development Keys ==="
echo "Copy these values into backend/.env"
echo ""

ENCRYPTION_KEY=$(generate_key)
JWT_KEY=$(generate_key)

echo "SHARD_ENCRYPTION_KEY_B64=${ENCRYPTION_KEY}"
echo "SHARD_JWT_SIGNING_KEY_B64=${JWT_KEY}"
echo ""
echo "Or paste these directly into backend/.env:"
echo "  SHARD_ENCRYPTION_KEY_B64=${ENCRYPTION_KEY}"
echo "  SHARD_JWT_SIGNING_KEY_B64=${JWT_KEY}"
