#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
operator_dir="$(mktemp -d)"
echo "Fresh validator run directory: $operator_dir"
export SOLANA_RPC=http://127.0.0.1:18899
cargo build-sbf --manifest-path program/Cargo.toml --sbf-out-dir "$operator_dir/build"
solana-keygen new --no-bip39-passphrase --silent -o "$operator_dir/payer.json"
solana-keygen new --no-bip39-passphrase --silent -o "$operator_dir/program.json"
export FIXTURE_PROGRAM
FIXTURE_PROGRAM="$(solana-keygen pubkey "$operator_dir/program.json")"
solana-test-validator --ledger "$operator_dir/ledger" --rpc-port 18899 --bind-address 127.0.0.1 --mint "$(solana-keygen pubkey "$operator_dir/payer.json")" >"$operator_dir/validator.log" 2>&1 &
validator_pid=$!
trap 'kill "$validator_pid" 2>/dev/null || true' EXIT
for i in $(seq 1 60); do
  if solana genesis-hash --url "$SOLANA_RPC" >/dev/null 2>&1; then break; fi
  sleep 1
done
export AUTHSHIFT_VALIDATOR_GENESIS
AUTHSHIFT_VALIDATOR_GENESIS="$(solana genesis-hash --url "$SOLANA_RPC")"
# Only this newly generated local-validator fixture is finalized at deployment.
export REQUIRE_CLOSED_CONTROL=1
export FIXTURE_ELF="$operator_dir/build/authshift_fixture.so"
solana program deploy --final --url "$SOLANA_RPC" --keypair "$operator_dir/payer.json" --program-id "$operator_dir/program.json" "$operator_dir/build/authshift_fixture.so"
node operator/run.mjs "$FIXTURE_PROGRAM" "$operator_dir/payer.json" "$operator_dir/run"
node src/cli.mjs verify-chain "$operator_dir/run/proof.json" > "$operator_dir/verified.json"
node src/cli.mjs scan "$(node -p "require('$operator_dir/run/proof.json').state")"
echo "Verified public report: $operator_dir/verified.json"
