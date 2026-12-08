//! Width-8 Poseidon2 hash function over the Goldilocks prime field (`p = 2^64 - 2^32 + 1`).
//!
//! Used inside the pure hash-based FRI-STARK AIR for note commitments, nullifiers, and depth-20
//! Merkle tree hashing (zero elliptic curves, zero trusted setup, `no_std`-compatible).
//!
//! Parameters:
//! - Width `t = 8` (rate = 4 elements = 256 bits, capacity = 4 elements = 256 bits)
//! - S-box: `x -> x^7` (`gcd(7, P - 1) = 1`)
//! - Rounds: `R_F = 8` full rounds (4 initial + 4 terminal), `R_P = 22` partial rounds
//! - Round constants: transparently derived via SHA-256("PQ_POSEIDON2_RC_V1" || round || col)

use pq_wots_ref::Sha256Backend;

use crate::goldilocks::Fp;

pub const POSEIDON2_WIDTH: usize = 8;
pub const POSEIDON2_RATE: usize = 4;
pub const POSEIDON2_FULL_ROUNDS_HALF: usize = 4;
pub const POSEIDON2_PARTIAL_ROUNDS: usize = 22;
pub const POSEIDON2_TOTAL_ROUNDS: usize = 2 * POSEIDON2_FULL_ROUNDS_HALF + POSEIDON2_PARTIAL_ROUNDS;

/// Internal round diagonal minus 1 (`M_I = I + diag(DIAG) + J`, standard Horizen/Plonky3 Goldilocks t=8).
pub const INTERNAL_DIAG_M1: [u64; POSEIDON2_WIDTH] = [
    0xFFFF_FFFF_0000_0000, // -1 mod P
    1,
    2,
    4,
    8,
    16,
    32,
    64,
];

/// Transparent round constant derived from `SHA256("PQ_P2_RC_V1" || round || col)`.
#[inline]
pub fn round_constant<H: Sha256Backend>(round: u8, col: u8) -> Fp {
    let tag = [round, col];
    let digest = H::hashv(&[b"PQ_P2_RC_V1", &tag]);
    let mut limb = [0u8; 8];
    limb.copy_from_slice(&digest[..8]);
    Fp::from_le_bytes_mod(limb)
}

/// Apply the 4x4 Poseidon2 circulant matrix `[[5,7,1,3],[4,6,1,1],[1,3,5,7],[1,1,4,6]]`.
#[inline]
fn apply_mat4(x: &mut [Fp; 4]) {
    let t0 = x[0].add(x[1]);
    let t1 = x[2].add(x[3]);
    let t2 = x[1].add(x[1]).add(t1); // 2*x1 + t1
    let t3 = x[3].add(x[3]).add(t0); // 2*x3 + t0
    let t4 = t1.add(t1).add(t1).add(t1).add(t3); // 4*t1 + t3
    let t5 = t0.add(t0).add(t0).add(t0).add(t2); // 4*t0 + t2
    let t6 = t3.add(t5);
    let t7 = t2.add(t4);
    x[0] = t6;
    x[1] = t5;
    x[2] = t7;
    x[3] = t4;
}

/// External MDS layer for width 8: apply `mat4` to each 4-element half, then add cross-half sums.
#[inline]
pub fn external_linear_layer(state: &mut [Fp; POSEIDON2_WIDTH]) {
    let mut a = [state[0], state[1], state[2], state[3]];
    let mut b = [state[4], state[5], state[6], state[7]];
    apply_mat4(&mut a);
    apply_mat4(&mut b);
    let mut i = 0;
    while i < 4 {
        let sum = a[i].add(b[i]);
        state[i] = a[i].add(sum);
        state[i + 4] = b[i].add(sum);
        i += 1;
    }
}

/// Internal linear layer for width 8: `state[i] = sum(state) + diag[i] * state[i]`.
#[inline]
pub fn internal_linear_layer(state: &mut [Fp; POSEIDON2_WIDTH]) {
    let mut sum = Fp::ZERO;
    let mut i = 0;
    while i < POSEIDON2_WIDTH {
        sum = sum.add(state[i]);
        i += 1;
    }
    i = 0;
    while i < POSEIDON2_WIDTH {
        state[i] = sum.add(state[i].mul(Fp::new(INTERNAL_DIAG_M1[i])));
        i += 1;
    }
}

/// Complete width-8 Poseidon2 permutation over Goldilocks `Fp`.
pub fn poseidon2_permute<H: Sha256Backend>(state: &mut [Fp; POSEIDON2_WIDTH]) {
    external_linear_layer(state);

    // First 4 full rounds
    let mut r = 0u8;
    while (r as usize) < POSEIDON2_FULL_ROUNDS_HALF {
        let mut c = 0usize;
        while c < POSEIDON2_WIDTH {
            state[c] = state[c].add(round_constant::<H>(r, c as u8)).pow7();
            c += 1;
        }
        external_linear_layer(state);
        r += 1;
    }

    // 22 partial rounds (S-box on lane 0 only)
    let partial_end = (POSEIDON2_FULL_ROUNDS_HALF + POSEIDON2_PARTIAL_ROUNDS) as u8;
    while r < partial_end {
        state[0] = state[0].add(round_constant::<H>(r, 0)).pow7();
        internal_linear_layer(state);
        r += 1;
    }

    // Final 4 full rounds
    while (r as usize) < POSEIDON2_TOTAL_ROUNDS {
        let mut c = 0usize;
        while c < POSEIDON2_WIDTH {
            state[c] = state[c].add(round_constant::<H>(r, c as u8)).pow7();
            c += 1;
        }
        external_linear_layer(state);
        r += 1;
    }
}

/// 2-to-1 Poseidon2 compression (`[Fp; 4] x [Fp; 4] -> [Fp; 4]`) for depth-20 Merkle trees.
pub fn poseidon2_compress<H: Sha256Backend>(left: [Fp; 4], right: [Fp; 4]) -> [Fp; 4] {
    let mut state = [
        left[0], left[1], left[2], left[3], right[0], right[1], right[2], right[3],
    ];
    poseidon2_permute::<H>(&mut state);
    [state[0], state[1], state[2], state[3]]
}

/// Domain-separated Poseidon2 sponge hash over an arbitrary slice of Goldilocks field elements.
pub fn poseidon2_hash<H: Sha256Backend>(domain_tag: u64, inputs: &[Fp]) -> [Fp; 4] {
    let mut state = [Fp::ZERO; POSEIDON2_WIDTH];
    state[4] = Fp::new(domain_tag);
    state[5] = Fp::new(inputs.len() as u64);

    let mut idx = 0;
    while idx < inputs.len() {
        let mut lane = 0;
        while lane < POSEIDON2_RATE && idx < inputs.len() {
            state[lane] = state[lane].add(inputs[idx]);
            lane += 1;
            idx += 1;
        }
        poseidon2_permute::<H>(&mut state);
    }
    if inputs.is_empty() {
        poseidon2_permute::<H>(&mut state);
    }
    [state[0], state[1], state[2], state[3]]
}
