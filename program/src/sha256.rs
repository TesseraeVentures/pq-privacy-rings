//! Native Solana `sol_sha256` syscall backend for `pq_wots_ref::Sha256Backend`.
//!
//! Uses `solana_sha256_hasher::hashv` (zero `unsafe`!), which invokes Solana's native `sol_sha256`
//! syscall (~100 CUs/call) on `target_os = "solana"` and pure-Rust SHA-256 on host tests.

use pq_wots_ref::Sha256Backend;

pub struct SolanaSha256;

impl Sha256Backend for SolanaSha256 {
    #[inline]
    fn hashv(slices: &[&[u8]]) -> [u8; 32] {
        #[cfg(target_os = "solana")]
        {
            solana_sha256_hasher::hashv(slices).to_bytes()
        }
        #[cfg(not(target_os = "solana"))]
        {
            pq_wots_ref::HostSha256::hashv(slices)
        }
    }
}
