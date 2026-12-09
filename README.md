# PQ Privacy Rings (Hash-Based + Lean 4 Verified)

End-to-end **post-quantum Privacy Rings on Solana** built with **Pinocchio** (zero Anchor), pure hash-based spend authorization (`WOTS+` via `sol_sha256`), quantum-safe encrypted note sealing (**NIST FIPS 203 `ML-KEM-768`** + `HKDF-SHA256` + `ChaCha20-Poly1305`), a **pure hash-based Depth-20 Goldilocks DEEP-ALI FRI-STARK** (zero elliptic curves, zero BN254, zero trusted setup), classical-to-PQ migration (`Ed25519-PoKoS`), and machine-checked **Lean 4** formal verification (`13 / 13` theorems, `0 sorry`, `0` custom axioms).

> **Quantum Solana Hackathon (Dec 9–16, 2026)** · Tracks: **Privacy** & **Developer Tools**  
> **Live Interactive Demo:** https://pq.whether.market  
> **Live Solana Devnet Program ID:** [`2boJY5UyShGKDAdSvpXnQCUVJWZHVaUXKZqySJwA1KLo`](https://explorer.solana.com/address/2boJY5UyShGKDAdSvpXnQCUVJWZHVaUXKZqySJwA1KLo?cluster=devnet)

---

## Live Solana Devnet Verification (Dec 9, 2026)

Deployed `target/deploy/pq_privacy_rings_program.so` (`221 KB`, zero Anchor) to **Solana Devnet** and executed the full end-to-end PQ Privacy Rings lifecycle live via [`examples/pq-devnet-runner/index.mjs`](examples/pq-devnet-runner/index.mjs):

| Step | Instruction | Real Devnet CUs | Live Solana Explorer Proof |
| :---: | :--- | :---: | :--- |
| Deploy | Pinocchio sBPF Binary (`221 KB`) | — | [`3Yswz9gQ…DpH4MJ7`](https://explorer.solana.com/tx/3Yswz9gQQVHCMFEsNQYjw254PGKJEDyCojNtaKNqkvSxJGQ7YAmsH81gFv5z9CZ6WkZAWYq2EjTUgkrtnDpH4MJ7?cluster=devnet) |
| Tag `0` | `InitPool` (`2B`) | **`3,380`** | [`3XnUzCUb…iU31g2M`](https://explorer.solana.com/tx/3XnUzCUb7wsZWdWQUJbKTsptYjVSAWTMNgptTmyC2rKXkGA2TEwudraQaJPGztRck9PJQ3mLogRGW78b9iU31g2M?cluster=devnet) |
| Tag `1` | `PqShieldDeposit` (SOL CPI + dual 20-depth trees) | **`647,765`** | [`3s7SzUi2…sgsKVo`](https://explorer.solana.com/tx/3s7SzUi28bGVRSwewQ9KoDJUyrEofvMn9a4Ya7xQxDUmTrTrStfyauFzrSTHfuYdFXEiZYxpMpCULdGKKsgsKVo?cluster=devnet) |
| Tag `2` | `UploadWotsChunk #0` (`834B`, 23 chains) | **`31,452`** | [`5StyrbSE…tX6DwZ1`](https://explorer.solana.com/tx/5StyrbSEcHZhBqLZqcoj3Py7rfkHWWTe2igWgcFsh6H8FGQFJb5EZxGFzhJnA21eqB22NoTv1D6dRkuJ8tX6DwZ1?cluster=devnet) |
| Tag `2` | `UploadWotsChunk #1` (`802B`, 22 chains) | **`34,316`** | [`64L2Pz3k…73EkET2`](https://explorer.solana.com/tx/64L2Pz3kTBD1ZBWQa18oYYRx35Z4xHSvZ1bVqfeszhH62HnFFX6VJB4XHedYVVb4EuKvUuX6coEs6ZXyP73EkET2?cluster=devnet) |
| Tag `2` | `UploadWotsChunk #2` (`802B`, 22 chains) | **`33,250`** | [`2pKTxYXj…BAcy2pGw`](https://explorer.solana.com/tx/2pKTxYXjvyAVYweXScEbk1D98DRDXAuDfHms3iCuV2c83T5ytK7TmKDXLq2GQqHcJRQvYTzvfQbSUzusBAcy2pGw?cluster=devnet) |
| Tag `3` | `FinalizeWotsSpend` (`845B`, real SOL payout) | **`29,605`** *(`128,623` total!)* | [`2jGwEPYX…RPQDxa6VZ`](https://explorer.solana.com/tx/2jGwEPYXUERBBbwBuUDrUwLnwXtXLzwytrSNsJ6hjBxH5fbLFMzNPsayga8swJS49XR4xwjF8PiBDoFRPQDxa6VZ?cluster=devnet) |
| Attack | Live Devnet Nullifier Replay Attempt | **REJECTED** | On-chain rejection: `Custom(0x6006)` `NullifierAlreadySpent` |
| Tag `4` | `MigrateClassicalToPq` (`113B`) | **`646,248`** | [`NeAhBmsF…1uUppUEg`](https://explorer.solana.com/tx/NeAhBmsFwneL41iDCEqhAcFybDKR21poE69uuHwwBGga9aXMkVN3RQPSJgpLQxkdMY7hcNo394hJoMP1uUppUEg?cluster=devnet) |
| Tag `5` | `SetPqUpgradeAuthority` (`Ed25519-PoKoS`) | **`139`** | [`12snjR1K…X5dBDeX`](https://explorer.solana.com/tx/12snjR1KYrBuDUdhdKqaP45GnHVBJvxEa5ZZqwyEXk59EKowpCm6qWSUj4wTbvEzWWBmqFVXQUPbaBQXX5dBDeX?cluster=devnet) |

---

## End-to-End Post-Quantum Stack

| Shielded Layer | Classical Privacy Rings *(Shor-Vulnerable)* | PQ Privacy Rings *(Quantum-Safe)* | Solana Pinocchio sBPF Implementation |
| :--- | :--- | :--- | :--- |
| **Spend Authorization** | Classical `Ed25519` | **Winternitz `WOTS+` (`w=16`, 67 SHA-256 chains)** | 32-byte `pk_hash`; 3 MTU-safe chunks (`834B / 802B / 802B`) via `sol_sha256` |
| **Note Commitments & Trees** | BN254 / Pedersen commitments | Dual Depth-20 **`SHA-256` + Goldilocks `Poseidon2`** trees (32-root history) | Zero-copy `PqPrivacyRingPool` (`3,456B`) |
| **Encrypted Note Delivery** | `X25519` HPKE *(HNDL vulnerable)* | **NIST FIPS 203 `ML-KEM-768` + `HKDF-SHA256` + `ChaCha20-Poly1305`** | `1,180B` AAD-bound sealed note; `sealed_notes_batch_hash` bound into WOTS+ & STARK |
| **Unlinkable Membership Proof** | BN254 Groth16 SNARK *(Shor + ceremony)* | **Depth-20 Goldilocks DEEP-ALI FRI-STARK** *(pure SHA-256)* | Zero-copy `no_std` verifier: `2×658B` header chunks + `5×≤771B` chunks/query (`~113 sol_sha256`/query) |
| **Anti-Replay & Migration** | Curve nullifiers | Deterministic `SpentNullifier` (`56B`) + `MigrateClassicalToPq` + **`Ed25519-PoKoS`** | Atomic classical nullifier burn + PQ note mint + PQ upgrade authority config |
| **Formal Verification** | Unverified | **Lean 4 (`formal/PqPrivacyRings.lean` + `lean-svm`)** | **13 / 13 theorems proved**, `0 sorry`, `0` custom axioms |

---

## Repository Layout & Open-Core Licensing

See [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md) for full details:

| Path | License | Contents |
| :--- | :--- | :--- |
| `crates/wots-ref/` | **MIT OR Apache-2.0** | Pure `no_std` Winternitz `WOTS+` (`w=16`), domain-separated SHA-256 commitments, depth-20 incremental Merkle tree, golden test vector exporter |
| `formal/` | **MIT OR Apache-2.0** | Machine-checked Lean 4 verification suite (`PqPrivacyRings.lean`, `CheckAxioms.lean`) & Rust↔TS golden vectors |
| `sdk/` | **MIT OR Apache-2.0** | Zero-dependency TypeScript/ESM SDK (`@tesserae/pq-privacy-rings-sdk`): WOTS+, Merkle proofs, `Ed25519-PoKoS`, all 9 MTU-safe Pinocchio instruction builders, binary account decoders, and `PqPrivacyRingClient` |
| `examples/` | **MIT OR Apache-2.0** | Interactive Rust prover + UI server (`pq-demo-server`), brand-neutral drop-in adapter (`privacy-ring-adapter`), and Agave SVM harness (`pq-svm-bench`) |
| `program/` | **BSL 1.1** → Apache-2.0 (`2029-12-09`) | Native Pinocchio Solana sBPF program (`180 KB` `.so`, zero Anchor, zero stack overflows, strict program-ownership checks, vault SOL transfer CPIs, Tags `0..=8`) |
| `crates/pq-core/` | **BSL 1.1** → Apache-2.0 (`2029-12-09`) | Goldilocks `Fp`/`Fp2`, width-8 Poseidon2, NIST FIPS 203 `ML-KEM-768` note sealing, pure SHA-256 FRI prover/verifier, Depth-20 DEEP-ALI FRI-STARK prover & zero-copy `no_std` verifier |
| `crates/pq-migration/` | **BSL 1.1** → Apache-2.0 (`2029-12-09`) | Classical BN254/Ed25519 → PQ migration bundle builder & `Ed25519-PoKoS` seed recovery commitments |

---

## Pinocchio sBPF Instructions, MTU Budget (`< 1,232B`), & Real Agave SVM CUs

Every instruction was executed end-to-end on **real Agave SVM (`LiteSVM`)** against the compiled `target/deploy/pq_privacy_rings_program.so` binary (`7/7` adversarial attacks rejected — see [BENCHMARKS.md](BENCHMARKS.md)):

| Tag | Instruction | Wire Payload | Chunks | Real Agave CUs | Key On-Chain Guarantees |
| :---: | :--- | :---: | :---: | :---: | :--- |
| `0` | `InitPool` | `2B` | `1` | **`3,380`** | Initializes dual SHA-256 + Poseidon2 depth-20 frontiers & empty roots |
| `1` | `PqShieldDeposit` | `73B` | `1` | **`647,702`** | Validates vault, runs SOL deposit CPI, inserts dual note commitments |
| `2` | `UploadWotsChunk` | `834B / 802B / 802B` | `3` | **`36.9K / 34.5K / 30.7K`** | Advances `23 + 22 + 22 = 67` WOTS+ chains via native `sol_sha256` |
| `3` | `FinalizeWotsSpend` | `845B` | `1` | **`29,606`** | Checks 3/3 WOTS+ chunks, `pk_hash`, Merkle path, conservation, `Clock::slot`, burns nullifier, settles vault payout (`128.6K` CUs total) |
| `4` | `MigrateClassicalToPq` | `113B` | `1` | **`646,303`** | Atomically burns classical nullifier & mints dual PQ note |
| `5` | `SetPqUpgradeAuthority` | `73B` | `1` | **`139`** | Binds PQ multisig authority, emergency timelock, & `Ed25519-PoKoS` recovery hash |
| `6` | `UploadStarkHeaderChunk` | `658B × 2` | `2` | **`418` / `388,307`** | Stages `1,312B` header & verifies DEEP-ALI OOD AIR algebraic identity + PoW grinding |
| `7` | `UploadStarkQueryChunk` | `≤ 771B × 5` | `5 / query` | **`548` / `228,247` avg** | Zero-copy verifies all `28/28` pure SHA-256 FRI-STARK queries directly from staging account |
| `8` | `FinalizeStarkPrivateSpend` | `9B` | `1` | **`1,115,763`** | Checks WOTS+ + `28/28` STARK queries + `spend_msg_hash` binding + burns nullifier (zero leaf index revealed!) |

---

## Lean 4 Formal Verification (`13 / 13` Theorems, `0 sorry`, `0` Custom Axioms)

Verified cleanly with `lake build` (`formal/PqPrivacyRings.lean` + `formal/CheckAxioms.lean`):

| Theorem | Formal Guarantee |
| :--- | :--- |
| `value_conservation` / `note_split_conservation` | Exact vault & split-note conservation (`in = out1 + out2 + withdraw + fee`) |
| `no_double_spend` / `spend_burns_nullifier_forever` | Spent nullifier permanently blocks replay |
| `trace_nullifier_permanence` | Multi-step execution trace preserves every burned nullifier forever |
| `no_classical_bypass` | PQ-committed note cannot be authorized by classical Ed25519 alone |
| `spend_requires_complete_wots` | Spend finalization requires all `3/3` WOTS+ chunks (`0b111`) |
| `wots_checksum_strictly_decreases` / `wots_checksum_fits_3_nibbles` | Any message-digit increase forces a checksum-digit decrease (anti-forgery) |
| `migration_conservation` | Classical-to-PQ migration conserves total shielded supply |
| `goldilocks_two64_eq_epsilon` | Exact `2^64 ≡ 2^32 - 1 (mod p)` Goldilocks reduction identity |
| `stark_spend_value_conservation` / `stark_spend_complete_and_no_replay` | Unlinkable STARK spend requires `28/28` FRI queries + WOTS+ binding + unspent nullifier |

---

## Quickstart & Verification Commands

```bash
# 1. Run full Rust test suite (WOTS+, ML-KEM-768, Goldilocks FRI-STARK, Migration, Pinocchio flow)
cargo test --workspace

# 2. Build the zero-Anchor Pinocchio Solana sBPF binary (~180 KB, 0 stack overflows)
cargo-build-sbf --manifest-path program/Cargo.toml -- --features bpf-entrypoint

# 3. Verify all 13 Lean 4 theorems & print axiom audit (0 sorry, 0 custom axioms)
cd formal && lake build

# 4. Run zero-dependency TypeScript/ESM SDK tests (golden Rust parity + all 9 wire builders)
cd sdk && npm test

# 5. Run the real Agave SVM (LiteSVM) CU benchmark + 7-attack security suite
cargo run --release --manifest-path examples/pq-svm-bench/Cargo.toml

# 6. Run the brand-neutral drop-in adapter example
node examples/privacy-ring-adapter/index.mjs

# 7. Launch the interactive PQ Privacy Rings playground (real Rust prover on http://127.0.0.1:8790)
cargo run --release -p pq-demo-server
```

---

## What Was Built During Quantum Solana (Dec 9–16, 2026)

* **Pre-Existing Foundation:** Base `lean-svm` Lean 4 → Solana SVM verification harness (`TesseraeVentures/lean-svm`) and classical BN254/Ed25519 Privacy Rings prototype (`zkpi.whether.market`).
* **Built New in This Repository (Dec 9–16, 2026):**
  1. Pure hash-based `WOTS+` (`w=16`) verifier, 3-chunk `WotsVerificationBuffer`, and hardened Pinocchio sBPF program (`program/`, `crates/wots-ref/`).
  2. End-to-end PQ cryptographic core (`crates/pq-core/`): Goldilocks `Fp`/`Fp2`, width-8 Poseidon2, NIST FIPS 203 `ML-KEM-768` + `ChaCha20-Poly1305` sealed notes, Depth-20 DEEP-ALI FRI-STARK prover + zero-copy `no_std` on-chain verifier.
  3. Classical-to-PQ migration bridge (`crates/pq-migration/`) with `Ed25519-PoKoS` seed recovery commitments and PQ upgrade-authority rotation.
  4. Machine-checked Lean 4 formal verification suite (`formal/`, `13/13` axiom-free theorems) mirrored onto `lean-svm` (`pq-privacy` branch).
  5. Zero-dependency TypeScript/ESM SDK (`sdk/`), brand-neutral drop-in adapter (`examples/privacy-ring-adapter/`), and interactive live Rust-prover playground UI (`ui/`, `examples/pq-demo-server/`).
