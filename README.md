# PQ Privacy Rings (Hash-Based + Lean 4 Verified)

End-to-end **post-quantum Privacy Rings on Solana** built with **Pinocchio** (zero Anchor), pure hash-based spend authorization (`WOTS+` via `sol_sha256`), quantum-safe encrypted note sealing (`ML-KEM-768` + `HKDF-SHA256` + `ChaCha20-Poly1305`), zero-curve hash-based ZK membership proofs, classical-to-PQ migration, and machine-checked **Lean 4** formal verification (`lean-svm`).

> **Quantum Solana Hackathon (Dec 9–16, 2026)** · Tracks: **Privacy** & **Developer Tools**

## End-to-End Post-Quantum Stack

| Layer | Classical Privacy Rings (Quantum-Vulnerable) | PQ Privacy Rings (Quantum-Safe) |
| :--- | :--- | :--- |
| **Spend Authorization** | Classical `Ed25519` | **Winternitz `WOTS+` (`w=16`, 67 chains)** verified via native `sol_sha256` + 3-chunk `WotsVerificationBuffer` |
| **Note Commitments & Tree** | BN254 / Pedersen commitments | Depth-20 `SHA-256` incremental Merkle tree (32-root history) + `SHA-256` domain-separated commitments |
| **Encrypted Note Delivery** | `X25519` HPKE *(Harvest-Now-Decrypt-Later vulnerable)* | **`ML-KEM-768` + `HKDF-SHA256` + `ChaCha20-Poly1305`** sealed notes |
| **Unlinkable Membership Proof** | BN254 Groth16 SNARK *(Shor-vulnerable)* | **Pure Hash-Based ZK Membership Proof** *(zero elliptic curves, zero trusted setup)* |
| **Anti-Replay & Migration** | Curve nullifiers | Deterministic `SHA-256` nullifier PDAs + `migrate_classical_ring_to_pq` + `Ed25519-PoKoS` recovery |
| **Formal Verification** | Unverified | **Lean 4 (`lean-svm`)** proofs (`value_conservation`, `no_double_spend`, `wots_chain_soundness`, `no_classical_bypass`) with zero `sorry` |

## What Was Built During Quantum Solana (Dec 9–16, 2026)

* **Pre-Existing Foundation:** Base `lean-svm` Lean 4 → Solana sBPF compiler and classical Privacy Rings architecture (`TesseraeVentures/lean-svm`).
* **Built New in This Repository (Dec 9–16, 2026):**
  1. Pure hash-based `WOTS+` (`w=16`) verifier and 3-chunk `WotsVerificationBuffer` in Pinocchio Rust using native `sol_sha256` syscalls.
  2. End-to-end PQ shielded pool (`PqPrivacyRingPool`), `ML-KEM-768` sealed notes, pure hash-based ZK membership verification, and `migrate_classical_ring_to_pq` bridge.
  3. Lean 4 formal verification suite (`formal/`) proving value conservation, one-time Winternitz key burn / no double-spend, and zero classical `Ed25519` bypass.
  4. TypeScript PQ Shielded SDK (`sdk/`) and live Solana Devnet demo UI with `sol_sha256` Compute Unit benchmarks.

## Licensing

This repository uses an Open-Core licensing model — see [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md):
* `formal/`, `sdk/`, `crates/wots-ref/`, `examples/`: **MIT OR Apache-2.0**
* `program/`, `crates/pq-core/`, `crates/pq-migration/`: **BSL 1.1** (converting to **Apache-2.0** on `2029-12-09`; all non-production, devnet, audit, and evaluation use permitted).
