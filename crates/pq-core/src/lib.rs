//! `pq-core`: End-to-End Post-Quantum Privacy Core for **PQ Privacy Rings** (BSL 1.1).
//!
//! - `goldilocks`: Goldilocks `Fp` (`2^64 - 2^32 + 1`) + `Fp2` extension + prover NTT (`no_std` verifier)
//! - `poseidon2`: Width-8 Goldilocks Poseidon2 permutation & compression (`no_std`)
//! - `seal`: NIST FIPS 203 `ML-KEM-768` + `HKDF-SHA256` + `ChaCha20-Poly1305` quantum-safe note sealing

#![cfg_attr(not(feature = "std"), no_std)]

pub mod fri;
pub mod goldilocks;
pub mod p2_tree;
pub mod poseidon2;
#[cfg(feature = "std")]
pub mod seal;
pub mod spend_stark;
