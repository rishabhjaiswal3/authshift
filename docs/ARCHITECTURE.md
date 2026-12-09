# Architecture and coverage

## User journeys

A protocol engineer opens Policy lab with the original five-key policy. Two Falcon-capable signers cannot force a PQ approval when three independent classical signers can satisfy the 3-of-5 threshold. Replacing one of those three signers closes that particular route. A classical signer that can upgrade the verifier remains a separate route. The graph exposes both. A change in the lab edits only the policy model.

The scanner reads a single address on the configured cluster. For a classic SPL mint it decodes COption<Pubkey> at byte 0 and 46. For classic SPL multisig authorities it validates m, n, initialization and distinct member keys. An SPL multisig is interpreted as a threshold only in a role for which the Token program applies that semantic. A signer in that multisig or a loader upgrade authority requires actual signer privilege. Arbitrary off-curve accounts are unknown. An on-curve key is a potential classical signing route and its custodian may be unknown.

For loader-v3 executables the scanner follows the Program entry to ProgramData and its optional upgrade authority. For recognized Vector PQ accounts it checks account owner, exact length, scheme, program-derived address with stored seed and bump. It considers both the signing key and Vector's program upgrade authority. For AUTHSHIFT-owned state it considers the current signer and the fixture's own upgrade path. Reads are bounded. After discovery a single getMultipleAccounts request checks that all relevant account bytes and owners still agree. The result reports the finalized common slot. Token-2022 extensions, Squads internals, arbitrary CPI composition, cross-program governance and organizational procedures require separate adapters or review.

## Policy engine

An any node is satisfied by one child. A threshold node requires k distinct member positions. A disabled control cannot approve. An unknown control may approve classically. The engine returns classical when it can exhibit sufficient classical approvals, PQ when every supported live quorum needs a PQ signature, disabled when quorum is unreachable, and unknown when uncertainty determines the answer. The solver tests equally weighted replacements by increasing cardinality and reports the first satisfying repair for at most 12 distinct classical leaves. It assumes PQ replacement of a leaf is feasible. The result is an exact cut for that bounded model. Administrative recovery policies have to be modeled explicitly. A common custodian of several keys can reduce operational independence.

## Program and transaction boundary

The 1152-byte application account stores magic, mode, current authority, application ID, counter, nonce, candidate key digest and an aligned 1024-byte prepared Falcon public key. Only the fixture owns the state data. Initialization requires both the new state account and the legacy owner signatures. Direct Falcon mode has registration, dual-authorized acceptance and an increment operation. The signed bytes bind instruction, program, state, application ID, candidate digest, application value, nonce and expiry slot. A registration changes the nonce. A successful operation advances it again. The direct scheme uses the published Blueshift Falcon crate and standard SHAKE mode. Wire signatures are zero-padded compressed Falcon-512. Each cluster demo generates a fresh fixture, application ID and signing key. The signed format has no explicit genesis field.

Vector mode accepts a destination only if the old authority and canonical Vector PQ account both sign the CPI. The fixture checks the destination program owner, scheme, length and PDA derivation. It then requires that saved signer for its protected increment. The adapter builds Advance and Passthrough using the external SDK. The API never accepts validator key material.

The local rehearsal uses Node/OpenSSL ML-DSA-44 and a separately domain-bound record. It tests possession and the state transition locally. Its bytes and signatures cannot authorize onchain Falcon actions. Local report provenance is self-contained; anyone can generate such a rehearsal.

## API

| Route | Input | Result |
| --- | --- | --- |
| GET /api/health | none | Application version |
| POST /api/lab | total, pq, threshold, verifier | Decision, graph, quorum witness and cut |
| POST /api/scan | address | RPC-checked supported control paths |
| POST /api/sample-scan | {} | Synthetic SPL layout decoded by the same scanner |
| POST /api/rehearse | {} | Fresh local signed transcript, checks and time |
| POST /api/verify | local receipt JSON | Recomputed local checks |
| GET /api/published | server-owned configuration | Pending, unavailable or RPC-verified chain proof |

JSON POST bodies are bounded. Live reads use only a server-configured RPC. No browser input can select an RPC, host path, program deployment or transaction sender.
