# Validation record for v0.1.0

| Component | Observed result |
| --- | --- |
| Node checks | 47 automated tests passed, zero failed or skipped. Tests include enumeration of quorum combinations up to seven signers, coherent scanner reads, tampered receipts, signed transaction serialization, packet size, HTTP endpoints and synthetic finalized-RPC history. |
| Actual local cryptography | Generated Ed25519 and ML-DSA-44 keypairs on Node 24.22.3 / OpenSSL 3.5.9, signed four messages, and exported evidence/local-run.json. A separate Python implementation using cryptography 50.0.0 verified all four signatures. Both implementations can use OpenSSL internally. |
| Desktop and phone-size UI | WebKit at 1440×900 and 390×844 exercised quorum change, fresh signed rehearsal and invalid-address scanner states. Horizontal fit checked at both sizes. Actual physical phones and wallet integrations were outside this test. |
| Legacy packet sizing | Serialized locally with signatures. Create/init 389 bytes; register 1,142; direct handover 927; legacy operation 204; direct Falcon increment 926. No chain compute or latency measurements are attached. |
| Rust/SBF | Rust source and host tests supplied. Rust/Cargo, Agave and the validator were unavailable in the build environment. No compiled .so or resolved Rust lockfile is included. |
| Falcon and Vector | The primary operator and optional Vector SDK runner are supplied as integration source. The Falcon signer dependency and Vector SDK could not be installed here. Neither onchain path has been executed here. |
| Live data and deployment | Public Devnet RPC was unreachable. No live scan, transaction confirmation, independent user, public deployment or public submission is claimed. The product keeps unknown and unpublished results visible. |
| Automation | Application, contract and manual local-validator CI definitions included. Hosted actions have not been run. The Chromium browser test is provided; observed browser results above used WebKit. |

The first acceptance milestone is a genuine validator run producing both refusal reasons, counter continuity, post-handover control graph and release-ELF comparison. The second is the same six transactions finalized on Devnet with the public evidence URL verified from another machine.
