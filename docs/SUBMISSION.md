# Quantum Solana submission working copy

**AUTHSHIFT** helps protocol teams discover which classical keys still control a Solana application, rehearse a post-quantum authority handover and verify that the application keeps working.

## 90-second judge demo

| Time | Show | Say |
| --- | --- | --- |
| 0–15s | 3-of-5 with two PQ signers; highlight the classical members | “Our team added two post-quantum signers. Can three old keys still approve? Here are the three that can.” |
| 15–30s | Alter the quorum; show verifier upgrade route | “We fixed the quorum. This upgrade key can still replace the code that checks it.” |
| 30–50s | Scan the new fixture; show the account and program owner; show the handover receipt | “These are the application and authority we migrated. The existing owner and the new Falcon key both approved.” |
| 50–70s | Finalized legacy rejection followed by authorized increment | “The old key tried the same application. It was rejected. The new authority advanced the same counter from 42 to 43.” |
| 70–90s | Reopen proof on a second machine; show remaining upgrade route or revoked authority | “You can inspect the failed and successful transactions and verify the binary that enforced the change.” |

Record rows three to five only after they are observed. For a local-only demonstration, explicitly show Local rehearsal or Local validator and use the matching scheme. A public Devnet claim needs finalized Devnet receipts. Record one continuous fixture identity across all chain steps.

## Before submitting

- Tag the pre-launch baseline. Keep a dated diff from the official build window. Disclose upstream Vector and Blueshift's Falcon implementation.
- Publish the real repository, demo URL, verified cluster and program/state addresses. Include the release SHA, tool versions, lockfile and transaction links. Report measured compute and serialized size from the submitted run.
- State which upgrade authorities remain active. Include one operator outside the team if a real person tries the tool and consents to attribution.
- Post the project on X and add that actual post URL to the submission description. The event listing requires it.
- Official brief: https://hackathons.solana.com/hackathons/quantum-solana
- Network roadmap: https://solana.com/news/solana-is-going-post-quantum
- Vector and Falcon: https://github.com/blueshift-gg/vector and https://github.com/blueshift-gg/solana-falcon512
