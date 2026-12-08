# Licensing Policy (`pq-privacy-rings`)

`pq-privacy-rings` is maintained by **Tesserae Ventures** under a clean **Open-Core** licensing split designed so developers, auditors, and formal-verification researchers can freely inspect, build, prove, and integrate the verification and SDK layers while preserving commercial licensing terms on the core on-chain protocol and migration engine.

## Directory License Map

| Path | License | Scope |
| :--- | :--- | :--- |
| `formal/` | **MIT OR Apache-2.0** | Lean 4 formal proofs (`PqPrivacyRings.lean`), kernel axiom audit, and cross-language golden test vectors |
| `sdk/` | **MIT OR Apache-2.0** | TypeScript client SDK, wire types, and wallet integration helpers |
| `crates/wots-ref/` | **MIT OR Apache-2.0** | Minimal reference Winternitz (`WOTS+`) SHA-256 primitives for open auditing and benchmarking |
| `examples/` | **MIT OR Apache-2.0** | Devnet walkthroughs, CU benchmark harnesses, and sample integrations |
| `program/` | **BSL 1.1** *(→ Apache-2.0 on `2029-12-09`)* | Pinocchio Solana sBPF PQ Privacy Rings program (`PqPrivacyRingPool`, `WotsVerificationBuffer`, `SpentNullifier`, hash-based ZK verifier, `PqUpgradeAuthorityConfig`) |
| `crates/pq-core/` | **BSL 1.1** *(→ Apache-2.0 on `2029-12-09`)* | Production Rust WOTS+ batch verifier, ML-KEM-768 note sealing, and pure hash-based ZK membership prover/verifier |
| `crates/pq-migration/` | **BSL 1.1** *(→ Apache-2.0 on `2029-12-09`)* | Classical-to-PQ shielded note migration bridge (`migrate_classical_ring_to_pq`) and `Ed25519-PoKoS` recovery flows |

## Non-Production & Evaluation Use

Under [LICENSE-BSL-1.1](LICENSE-BSL-1.1), **all non-production uses**—including local compilation, Solana devnet/testnet deployment and testing, hackathon judging, security auditing, formal verification (`lake build`), and academic benchmarking—are permitted without a commercial license.

## Commercial Licensing

Mainnet production deployment, commercial wallet/custody integration, or offering a hosted RPC, relayer, proving, or confidential-transfer service incorporating the BSL-1.1 components requires a commercial license from **Tesserae Ventures** prior to the Change Date (`2029-12-09`).
