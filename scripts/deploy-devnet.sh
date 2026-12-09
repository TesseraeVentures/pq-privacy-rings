#!/usr/bin/env bash
set -euo pipefail

# One-command Solana Devnet deploy & live end-to-end verification script for PQ Privacy Rings.
# Usage: bash scripts/deploy-devnet.sh

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SO_PATH="$ROOT_DIR/target/deploy/pq_privacy_rings_program.so"
RPC_URL="${RPC_URL:-https://api.devnet.solana.com}"
PAYER_KEYPAIR="${PAYER_KEYPAIR:-$HOME/.config/solana/id.json}"

if [ ! -f "$SO_PATH" ]; then
  echo "Building Pinocchio sBPF binary..."
  cargo-build-sbf --manifest-path "$ROOT_DIR/program/Cargo.toml" -- --features bpf-entrypoint
fi

echo "Deploying $SO_PATH to $RPC_URL..."
DEPLOY_OUT="$(solana program deploy "$SO_PATH" --url "$RPC_URL" --keypair "$PAYER_KEYPAIR" --output json)"
PROGRAM_ID="$(printf '%s' "$DEPLOY_OUT" | node -e 'const d = JSON.parse(require("fs").readFileSync(0,"utf8")); console.log(d.programId);')"
echo "Deployed PQ Privacy Rings Program ID: $PROGRAM_ID"

echo "Running live end-to-end RPC suite via @tesserae/pq-privacy-rings-sdk..."
RPC_URL="$RPC_URL" PROGRAM_ID="$PROGRAM_ID" PAYER_KEYPAIR="$PAYER_KEYPAIR" \
  node "$ROOT_DIR/examples/pq-devnet-runner/index.mjs"
