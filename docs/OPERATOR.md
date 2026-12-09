# Operator handoff

## 1. Run the app and independent checks

Use Node 24.22.3 or a supported Node 24 release with ML-DSA-44 key import, generation and signing. The app needs no npm runtime dependencies.

```sh
npm ci --offline
npm run check
npm start
```

Open http://127.0.0.1:4173. In Policy lab choose 5 signers, 2 PQ, threshold 3 and a classical verifier upgrade key. Move to a PQ quorum and inspect why the upgrade key still matters. In Authority scanner, Load sample mint runs the same decoder against labeled synthetic account bytes. For a real scan enter an address with an accessible Devnet RPC.

```sh
node src/cli.mjs demo /tmp/authshift-new-receipt.json
node src/cli.mjs verify /tmp/authshift-new-receipt.json
python3 -m venv .venv
. .venv/bin/activate
python -m pip install cryptography==50.0.0 -r operator/requirements.txt
python operator/verify_local.py /tmp/authshift-new-receipt.json
```

## 2. Run the primary Falcon path on a fresh local validator

Install the Agave CLI, cargo-build-sbf, Rust/Cargo, Node and the above Python environment. From the repository root run:

```sh
bash operator/validator-smoke.sh
```

The script creates a temporary validator, builds the program, deploys it at a fresh address with its upgrade authority revoked on this ephemeral validator, signs all operations locally, compares finalized data and stops its own validator. Keep the printed run directory private. The same script is wired to the manual validator CI job. Record the actual tool versions, resolved Cargo.lock and passing job URL on the release commit. If the local CLI lacks cargo-build-sbf, install the Agave platform tools before continuing.

## 3. Devnet on a developer workstation

Use a disposable payer funded with Devnet SOL for program deployment, rent and fees. Confirm the RPC's genesis and the balance first. Each run creates a fresh nonfinancial counter. The primary path embeds Blueshift's Falcon verifier directly. It can operate without a public Vector deployment.

```sh
export SOLANA_RPC=https://api.devnet.solana.com
export TEST_PAYER=/absolute/path/to/disposable-devnet-payer.json
mkdir -p runs/release
solana genesis-hash --url "$SOLANA_RPC"
solana balance --url "$SOLANA_RPC" --keypair "$TEST_PAYER"
cargo build-sbf --manifest-path program/Cargo.toml --sbf-out-dir runs/release/build
solana-keygen new --no-bip39-passphrase -o runs/release/program-keypair.json
export FIXTURE_PROGRAM="$(solana-keygen pubkey runs/release/program-keypair.json)"
solana program deploy --url "$SOLANA_RPC" --keypair "$TEST_PAYER" --program-id runs/release/program-keypair.json runs/release/build/authshift_fixture.so
node operator/run.mjs "$FIXTURE_PROGRAM" "$TEST_PAYER" runs/release/first-run
FIXTURE_ELF=runs/release/build/authshift_fixture.so node src/cli.mjs verify-chain runs/release/first-run/proof.json
```

The run initializes the counter at 42, registers the Falcon public key, hands over control with both authorizations, submits an old-key operation expected to finalize with fixture error 6001, advances to 43 under Falcon, and resubmits the earlier signed operation in a distinct transaction expecting error 6003. The operator records bytes, slots, exact errors and observed compute units. Some RPCs disable transaction history. Use a history-capable endpoint. After any timeout, locate the last saved signature in proof.json and check its finalized status before starting a new run. The journal is written before broadcast and the operator refuses to overwrite existing run directories.

Pin the independently deployed program ID. Compare the deployed bytes to the exact local build including any loader padding. The verifier returns the ProgramData address, current upgrade authority and deployed byte hash. Keep an upgradeable test deployment visibly labeled. The authority scanner should still show the effective upgrade dependency. Moving a production authority or making a deployment immutable is outside this fixture run.

## 4. Publish only checked evidence

Copy the public proof.json alone to a read-only path on the web host. A run directory also contains a private Falcon key and must stay on the operator's workstation. Configure the host:

```sh
export FIXTURE_PROGRAM='<deployed fixture program>'
export CHAIN_PROOF='/absolute/path/to/public/proof.json'
export SOLANA_RPC='https://api.devnet.solana.com'
HOST=0.0.0.0 PORT=4173 npm start
```

Use your hosting platform's HTTPS endpoint. The Dockerfile serves the same application. With containers, mount the public proof file read-only and set CHAIN_PROOF to its in-container path. The app re-reads finalized RPC records, verifies expected instructions and error codes and checks the final application state before displaying the chain panel. Keep the completed reference fixture at 43 for the published report. A later change intentionally invalidates this exact end-state check. The raw receipt viewer accepts only public local-v1 receipts. No browser wallet or signing server is needed on the web host.

## 5. Optional Vector adapter on a separate local validator

This adapter targets Blueshift's combined-program revision with 76-byte header, Falcon scheme byte 4, finite expiry, and Passthrough CPI. Record the tested upstream Git SHA. Earlier per-scheme revisions are incompatible.

1. Clone github.com/blueshift-gg/vector on the workstation. Build its program with its documented `cargo build-sbf --arch v0 --manifest-path programs/vector/Cargo.toml`. Build its TypeScript SDK in its own workspace with its committed lockfile.
2. Start a fresh validator loading the built Vector binary using `--bpf-program vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV /absolute/path/to/vector.so`. Deploy the AUTHSHIFT fixture separately. Set SOLANA_RPC to this localhost endpoint and AUTHSHIFT_VALIDATOR_GENESIS to its full genesis hash.
3. Install the compiled SDK locally and its compatible peer, for example `npm install --no-save --package-lock=false /absolute/path/to/vector/sdk/ts @solana/web3.js@3.2.1` in the project. Confirm the SDK exposes the combined-program API documented in its README.
4. Create a fresh fixture with `node operator/new-fixture.mjs "$FIXTURE_PROGRAM" "$TEST_PAYER"`. Keep its printed address as STATE. Run `node operator/vector-smoke.mjs "$FIXTURE_PROGRAM" "$STATE" "$TEST_PAYER" runs/vector-first`.
5. Review the initialization, Passthrough handover and continued operation against that validator. The optional adapter records observations separately. The dashboard's six-transaction proof checker currently handles the direct Falcon route. Public Devnet availability and SDK compatibility require independent testing.
