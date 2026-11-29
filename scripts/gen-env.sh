#!/usr/bin/env bash
# Generate .env locally. Run this yourself; it never prints the secrets.
# Usage: bash scripts/gen-env.sh
set -euo pipefail

cd "$(dirname "$0")/.."

if [ -f .env ]; then
  echo ".env already exists — refusing to overwrite. Delete it first if you want a fresh one."
  exit 1
fi

rand_hex() { openssl rand -hex "$1"; }

{
  echo "# Salon Central local development environment. Generated $(date -u +%FT%TZ)."
  echo "# Postgres connection string (matches the local dev cluster in README; adjust if using docker compose)."
  echo "DATABASE_URL=postgres://postgres@localhost:55432/salon_central"
  echo "TOKEN_SIGNING_KEY=$(rand_hex 32)"
  echo "ADMIN_BOOTSTRAP_KEY=$(rand_hex 24)"
  echo "BIND_ADDR=127.0.0.1:8080"
  echo "PUBLIC_BASE_URL=http://localhost:8080"
  echo "DATA_DIR=./data"
  echo "RUST_LOG=info"
} > .env

chmod 600 .env 2>/dev/null || true
echo ".env written ($(wc -l < .env) lines). Secrets were generated locally and not displayed."
