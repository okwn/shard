#!/usr/bin/env bash
# bootstrap-env.sh — Copy .env.example files to .env and generate keys.
# Run this once after cloning the repository.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"

echo "==> Copying .env.example files..."
cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
cp "$ROOT_DIR/backend/.env.example" "$ROOT_DIR/backend/.env"
cp "$ROOT_DIR/frontend/.env.example" "$ROOT_DIR/frontend/.env"

echo "==> Generating cryptographic keys..."
ENCRYPTION_KEY=$(openssl rand -base64 32)
JWT_KEY=$(openssl rand -base64 32)

sed -i.bak "s|REPLACE_WITH_BASE64_32_BYTE_KEY|${ENCRYPTION_KEY}|g" "$ROOT_DIR/backend/.env"
sed -i.bak "s|REPLACE_WITH_BASE64_32_BYTE_KEY|${JWT_KEY}|g" "$ROOT_DIR/backend/.env"
rm -f "$ROOT_DIR/backend/.env.bak"

echo ""
echo "==> Done. Environment files ready at:"
echo "   $ROOT_DIR/.env"
echo "   $ROOT_DIR/backend/.env"
echo "   $ROOT_DIR/frontend/.env"
echo ""
echo "==> Next steps:"
echo "   1. Review the .env files if needed"
echo "   2. Run: make up"
echo "   3. Run: make seed"
echo "   4. Open: http://localhost:5173"
