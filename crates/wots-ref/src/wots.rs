//! Winternitz One-Time Signatures (`WOTS+`, `w = 16`, SHA-256) with RFC 8391-style per-chain and
//! per-step domain separation and 3-chunk MTU-safe Solana verification.
//!
//! Parameters:
//! - Hash output size `n = 32` bytes (256 bits)
//! - Winternitz parameter `w = 16` (`log2(w) = 4` bits per digit, max step = 15)
//! - Message chains `len1 = 64` (32 bytes * 2 nibbles/byte)
//! - Checksum chains `len2 = 3` (max checksum = 64 * 15 = 960 < 16^3 = 4096)
//! - Total chains `len = 67` (`67 * 32 = 2,144` bytes per signature)
//! - Public key on-chain footprint: `32`-byte `pk_hash` + `32`-byte `pk_seed`

use crate::hash::{ct_eq_32, Sha256Backend, DOMAIN_WOTS_CHAIN, DOMAIN_WOTS_PK, DOMAIN_WOTS_SK};

pub const WOTS_W: usize = 16;
pub const WOTS_MAX_STEP: u8 = 15;
pub const WOTS_LEN1: usize = 64;
pub const WOTS_LEN2: usize = 3;
pub const WOTS_CHAINS: usize = WOTS_LEN1 + WOTS_LEN2; // 67
pub const WOTS_SIG_BYTES: usize = WOTS_CHAINS * 32; // 2,144

/// 3 MTU-safe chunks (`23 + 22 + 22 = 67` chains -> `736B`, `704B`, `704B` per Solana transaction).
pub const WOTS_NUM_CHUNKS: usize = 3;
pub const WOTS_CHUNK_RANGES: [(usize, usize); WOTS_NUM_CHUNKS] = [(0, 23), (23, 45), (45, 67)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WotsError {
    InvalidChunkIndex,
    InvalidChunkLength,
    PublicKeyHashMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WotsKeypair {
    pub sk_seed: [u8; 32],
    pub pk_seed: [u8; 32],
    pub pk_chains: [[u8; 32]; WOTS_CHAINS],
    pub pk_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WotsSignature {
    pub chains: [[u8; 32]; WOTS_CHAINS],
}

impl WotsSignature {
    pub fn to_bytes(&self) -> [u8; WOTS_SIG_BYTES] {
        let mut out = [0u8; WOTS_SIG_BYTES];
        let mut i = 0;
        while i < WOTS_CHAINS {
            out[i * 32..(i + 1) * 32].copy_from_slice(&self.chains[i]);
            i += 1;
        }
        out
    }

    pub fn from_bytes(bytes: &[u8; WOTS_SIG_BYTES]) -> Self {
        let mut chains = [[0u8; 32]; WOTS_CHAINS];
        let mut i = 0;
        while i < WOTS_CHAINS {
            chains[i].copy_from_slice(&bytes[i * 32..(i + 1) * 32]);
            i += 1;
        }
        Self { chains }
    }

    pub fn chunk_slice(&self, chunk_idx: usize) -> Result<&[[u8; 32]], WotsError> {
        if chunk_idx >= WOTS_NUM_CHUNKS {
            return Err(WotsError::InvalidChunkIndex);
        }
        let (start, end) = WOTS_CHUNK_RANGES[chunk_idx];
        Ok(&self.chains[start..end])
    }
}

/// Extract the 64 message nibbles (big-endian per byte) plus 3 big-endian checksum nibbles.
///
/// Checksum `c = sum_{i=0..63} (15 - d_i)` prevents forgery by advancing any message chain forward
/// without also rolling back at least one checksum chain (which requires inverting SHA-256).
#[inline]
pub fn compute_digits(msg_hash: &[u8; 32]) -> [u8; WOTS_CHAINS] {
    let mut digits = [0u8; WOTS_CHAINS];
    let mut csum: u16 = 0;

    let mut i = 0;
    while i < 32 {
        let hi = msg_hash[i] >> 4;
        let lo = msg_hash[i] & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (WOTS_MAX_STEP - hi) as u16;
        csum += (WOTS_MAX_STEP - lo) as u16;
        i += 1;
    }

    // 12-bit checksum encoded as 3 big-endian base-16 nibbles (max value 960 <= 4095)
    digits[64] = ((csum >> 8) & 0x0f) as u8;
    digits[65] = ((csum >> 4) & 0x0f) as u8;
    digits[66] = (csum & 0x0f) as u8;
    digits
}

/// Evaluate `steps` iterations of the tweakable WOTS+ hash chain starting at `(chain_idx, start_step)`.
#[inline]
pub fn wots_chain<H: Sha256Backend>(
    pk_seed: &[u8; 32],
    chain_idx: u8,
    start_step: u8,
    steps: u8,
    input: [u8; 32],
) -> [u8; 32] {
    let mut acc = input;
    let mut s = 0u8;
    while s < steps {
        let step_tag = [chain_idx, start_step + s];
        acc = H::hashv(&[DOMAIN_WOTS_CHAIN, pk_seed, &step_tag, &acc]);
        s += 1;
    }
    acc
}

/// Derive secret element `sk[chain_idx]` deterministically from `(sk_seed, pk_seed, chain_idx)`.
#[inline]
pub fn derive_sk_element<H: Sha256Backend>(
    sk_seed: &[u8; 32],
    pk_seed: &[u8; 32],
    chain_idx: u8,
) -> [u8; 32] {
    let idx = [chain_idx];
    H::hashv(&[DOMAIN_WOTS_SK, sk_seed, pk_seed, &idx])
}

/// Compress all 67 public key chain endpoints + `pk_seed` into a single 32-byte `pk_hash`.
///
/// Uses incremental two-stage folding over fixed 32-byte buffers so `sol_sha256` never needs a
/// 69-element slice array on the Solana BPF stack.
#[inline]
pub fn wots_pk_hash<H: Sha256Backend>(
    pk_seed: &[u8; 32],
    pk_chains: &[[u8; 32]; WOTS_CHAINS],
) -> [u8; 32] {
    // Hash each of the 3 chunk ranges first, then bind them with DOMAIN_WOTS_PK and pk_seed.
    // This keeps stack frames small on sBPF (max 24 slice pointers per sol_sha256 call).
    let mut chunk_digests = [[0u8; 32]; WOTS_NUM_CHUNKS];
    let mut c = 0;
    while c < WOTS_NUM_CHUNKS {
        let (start, end) = WOTS_CHUNK_RANGES[c];
        let count = end - start;
        let mut refs: [&[u8]; 24] = [&[]; 24];
        let c_tag = [c as u8];
        refs[0] = &c_tag;
        let mut j = 0;
        while j < count {
            refs[j + 1] = &pk_chains[start + j];
            j += 1;
        }
        chunk_digests[c] = H::hashv(&refs[..count + 1]);
        c += 1;
    }

    H::hashv(&[
        DOMAIN_WOTS_PK,
        pk_seed,
        &chunk_digests[0],
        &chunk_digests[1],
        &chunk_digests[2],
    ])
}

/// Generate a complete WOTS+ keypair from `(sk_seed, pk_seed)`.
pub fn wots_keygen<H: Sha256Backend>(sk_seed: [u8; 32], pk_seed: [u8; 32]) -> WotsKeypair {
    let mut pk_chains = [[0u8; 32]; WOTS_CHAINS];
    let mut i = 0usize;
    while i < WOTS_CHAINS {
        let sk_i = derive_sk_element::<H>(&sk_seed, &pk_seed, i as u8);
        pk_chains[i] = wots_chain::<H>(&pk_seed, i as u8, 0, WOTS_MAX_STEP, sk_i);
        i += 1;
    }
    let pk_hash = wots_pk_hash::<H>(&pk_seed, &pk_chains);
    WotsKeypair {
        sk_seed,
        pk_seed,
        pk_chains,
        pk_hash,
    }
}

/// Sign a 32-byte `msg_hash` using `(sk_seed, pk_seed)`.
///
/// SECURITY: Each `(sk_seed, pk_seed)` pair MUST be used at most once!
pub fn wots_sign<H: Sha256Backend>(
    sk_seed: &[u8; 32],
    pk_seed: &[u8; 32],
    msg_hash: &[u8; 32],
) -> WotsSignature {
    let digits = compute_digits(msg_hash);
    let mut chains = [[0u8; 32]; WOTS_CHAINS];
    let mut i = 0usize;
    while i < WOTS_CHAINS {
        let sk_i = derive_sk_element::<H>(sk_seed, pk_seed, i as u8);
        chains[i] = wots_chain::<H>(pk_seed, i as u8, 0, digits[i], sk_i);
        i += 1;
    }
    WotsSignature { chains }
}

/// Incrementally verify one chunk (`0`, `1`, or `2`) of a WOTS+ signature, writing the recovered
/// public key chain endpoints directly into `pk_chains_out[start..end]`.
///
/// Returns the exact number of SHA-256 chain steps executed in this chunk (useful for CU telemetry).
pub fn verify_wots_chunk<H: Sha256Backend>(
    pk_seed: &[u8; 32],
    msg_hash: &[u8; 32],
    chunk_idx: usize,
    chunk_sig: &[[u8; 32]],
    pk_chains_out: &mut [[u8; 32]; WOTS_CHAINS],
) -> Result<u32, WotsError> {
    if chunk_idx >= WOTS_NUM_CHUNKS {
        return Err(WotsError::InvalidChunkIndex);
    }
    let (start, end) = WOTS_CHUNK_RANGES[chunk_idx];
    if chunk_sig.len() != end - start {
        return Err(WotsError::InvalidChunkLength);
    }
    let digits = compute_digits(msg_hash);
    let mut hash_calls = 0u32;
    let mut offset = 0usize;
    while start + offset < end {
        let chain_idx = start + offset;
        let d = digits[chain_idx];
        let remaining = WOTS_MAX_STEP - d;
        pk_chains_out[chain_idx] =
            wots_chain::<H>(pk_seed, chain_idx as u8, d, remaining, chunk_sig[offset]);
        hash_calls += remaining as u32;
        offset += 1;
    }
    Ok(hash_calls)
}

/// Verify a complete 67-chain WOTS+ signature against `(pk_seed, msg_hash, expected_pk_hash)`.
pub fn verify_wots_full<H: Sha256Backend>(
    pk_seed: &[u8; 32],
    msg_hash: &[u8; 32],
    sig: &WotsSignature,
    expected_pk_hash: &[u8; 32],
) -> Result<u32, WotsError> {
    let mut recovered = [[0u8; 32]; WOTS_CHAINS];
    let mut total_hashes = 0u32;
    let mut c = 0;
    while c < WOTS_NUM_CHUNKS {
        let (start, end) = WOTS_CHUNK_RANGES[c];
        total_hashes += verify_wots_chunk::<H>(
            pk_seed,
            msg_hash,
            c,
            &sig.chains[start..end],
            &mut recovered,
        )?;
        c += 1;
    }
    let computed_pk_hash = wots_pk_hash::<H>(pk_seed, &recovered);
    // 3 chunk digests + 1 final pk_hash digest = 4 additional SHA-256 calls
    total_hashes += 4;
    if !ct_eq_32(&computed_pk_hash, expected_pk_hash) {
        return Err(WotsError::PublicKeyHashMismatch);
    }
    Ok(total_hashes)
}
