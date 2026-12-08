//! Domain-separated SHA-256 backend abstraction matching Solana's native `sol_sha256` syscall.

use sha2::{Digest, Sha256};

/// Domain separation tags — fixed byte prefixes across Rust, Solana sBPF, TypeScript, and Lean 4.
pub const DOMAIN_WOTS_SK: &[u8] = b"PQ_WOTS_SK_V1";
pub const DOMAIN_WOTS_CHAIN: &[u8] = b"PQ_WOTS_CHAIN_V1";
pub const DOMAIN_WOTS_PK: &[u8] = b"PQ_WOTS_PK_V1";
pub const DOMAIN_NOTE: &[u8] = b"PQ_NOTE_V1";
pub const DOMAIN_NULLIFIER: &[u8] = b"PQ_NF_V1";
pub const DOMAIN_MERKLE_NODE: &[u8] = b"PQ_NODE_V1";
pub const DOMAIN_SPEND_MSG: &[u8] = b"PQ_SPEND_V1";
pub const DOMAIN_MIGRATE_MSG: &[u8] = b"PQ_MIGRATE_V1";
pub const DOMAIN_POKOS: &[u8] = b"PQ_POKOS_V1";

/// Pluggable SHA-256 backend so identical verification code runs on host/WASM (`HostSha256`)
/// and inside Solana sBPF (`SolanaSha256` backed by `pinocchio::syscalls::sol_sha256`).
pub trait Sha256Backend {
    fn hashv(slices: &[&[u8]]) -> [u8; 32];
}

/// Standard pure-Rust SHA-256 implementation (`sha2` crate).
pub struct HostSha256;

impl Sha256Backend for HostSha256 {
    #[inline]
    fn hashv(slices: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for s in slices {
            hasher.update(s);
        }
        let out = hasher.finalize();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&out);
        digest
    }
}

/// Constant-time 32-byte equality comparison.
#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}
