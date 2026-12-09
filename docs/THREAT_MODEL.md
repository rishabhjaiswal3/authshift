# Threat model

**Claim being tested.** Following handover, this fixture accepts a matching fresh PQ-authorized operation, refuses a legacy-only operation, and preserves its application identifier and value across migration. The scanner separately assesses who can replace the code enforcing that claim.

| Boundary | Control and remaining assumption |
| --- | --- |
| Legacy signer at handover | Before migration the old signer controls the fixture. Registration is candidate selection. Acceptance also requires proof of destination control. A compromised old authority can select its own new PQ key before handover. |
| Application signer | Direct verification binds the operation, account, authorized key, state, nonce and expiry. Vector uses its own digest and runtime signer privilege. The program has no classical recovery path after handover. Loss of the new key can permanently lock this fixture. |
| Upgrade authority | The program and any external verifier have their own governance. A classical upgrader can replace enforcement. A green application-level signature cannot close that route. The scanner traces supported upgrades and keeps unknown paths explicit. |
| Onchain evidence | Trust the configured RPC to return finalized Solana history. Pin program ID and optionally set FIXTURE_ELF for byte comparison. Recheck with an independent node. A signed local transcript establishes key possession in a rehearsal; it cannot establish when or where a public transaction occurred. |
| Code provenance | Public program IDs and loader state identify a deployment. Inspect the binary and review dependency versions. An upgrade at or after the first observed transaction causes the historical checker to fail conservatively. |
| Key handling | Live keys stay on the operator machine. The local rehearsal generates short-lived test keys in the Node process. It provides no custody, recovery, secure memory erasure, hardware signing or production SLA. |
| Coverage | Private recovery agreements, upstream chain consensus, unsupported PDA controllers, dependencies beyond the named scope and unmodeled administrative roles remain outside the claim. |
| Public hosting | The process bounds input, concurrency and request credits. Read-only scan requests can consume RPC quota. Terminate TLS at the host. Public proof files contain account addresses and signatures. |
| Existing cryptography | Standard-mode ML-DSA-44 is used locally and Blueshift Falcon-512 verifies onchain in the proposed deployment. Independent review and validator evidence are required before broader use. |

The migration writer targets one newly created AUTHSHIFT counter. SPL mints and loader-v3 programs are supported as read-only inventory. No endpoint transfers their live authorities. The sample has no asset balances.
