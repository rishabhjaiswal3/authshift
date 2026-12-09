# AUTHSHIFT

**Can a classical key still control your Solana application after you migrate its authority?**

AUTHSHIFT traces supported signer and upgrade dependencies, computes the smallest modeled changes that would require a PQ approval, and verifies that one disposable application continues operating after handover. Its unit of proof is a named authority on a specific application and cluster.

## Start here

```sh
npm ci --offline
npm run check
npm start
```

Open http://127.0.0.1:4173 with Node 24.22.3. Run the policy lab, inspect the sample SPL mint, then open **Migration evidence → Run signed rehearsal → Download signed receipt**. A fresh rehearsal works without an RPC, browser wallet or API key. The CLI can independently replay a receipt with `node src/cli.mjs verify evidence/local-run.json`. A second implementation lives in `operator/verify_local.py`.

**Developer handoff:** [Operator runbook](docs/OPERATOR.md) · [Architecture and coverage](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Judge demo](docs/SUBMISSION.md) · [Validation record](docs/VALIDATION.md).

## Components

| Surface | Behavior |
| --- | --- |
| Policy lab | Models independent signers, quorum thresholds, alternative authorization paths and verifier upgrades. Shows a classical witness and an exact bounded remediation set. |
| Scanner | Reads finalized classic SPL mint/freeze authorities, native SPL multisigs, loader-v3 upgrade authorities, supported Vector signer PDAs and the AUTHSHIFT fixture. Rechecks dependencies in a single bank. |
| Local proof | Creates native Ed25519 and ML-DSA-44 signatures, performs the modeled handover, checks legacy rejection, continued operation and replay, exports an independently verifiable transcript. |
| Rust fixture | Counter with a checked two-party handover. Direct Falcon-512 verification or an authenticated Vector signer PDA controls subsequent updates. |
| Operator | Creates a fresh account, registers the Falcon key, submits a six-transaction lifecycle and journals signatures before broadcast. The optional Vector adapter has a separate validator runner. |
| Evidence | Reconstructs the supported direct Falcon lifecycle from the configured RPC. Checks the expected program ID, common state account, exact refusal codes, continued counter, loaded bytecode slot, upgrade authority and optional release ELF. |
| Web host | Stateless Node HTTP API and responsive dashboard. Reads a configured public chain proof. Keys for validator/Devnet transactions stay on the operator machine. |

## Build status

The application and local cryptographic rehearsal were executed. This package contains an actual signed **local** evidence file. The Rust/Vector integration, SBF binary, validator and public Devnet execution are pending verification in a Solana toolchain environment. No transaction signatures or onchain benchmarks have been invented. See the validation record for the exact checks.

This v0.1 baseline was prepared while the organizer page still displayed **Scheduled**. On entry, disclose the baseline, third-party cryptographic implementation and all subsequent competition-window contributions.
