//! Pure hash-based **FRI (Fast Reed-Solomon Interactive Oracle Proof of Proximity)** over the
//! Goldilocks field (`Fp`) with quadratic extension (`Fp2`) challenges and **SHA-256** Merkle
//! commitments & Fiat-Shamir transcript.
//!
//! - **Zero elliptic curves**, **zero lattices**, **zero trusted setup**
//! - **`no_std` verifier** designed to run natively inside Pinocchio Solana sBPF via `sol_sha256`
//! - **Prover** gated under `#[cfg(feature = "std")]`

use pq_wots_ref::hash::ct_eq_32;
use pq_wots_ref::Sha256Backend;

use crate::goldilocks::{Fp, Fp2, GENERATOR};

/// Blowup factor `B = 8` (rate `rho = 1/8` -> `3` bits of soundness per FRI query before grinding).
pub const FRI_BLOWUP: usize = 8;
pub const FRI_LOG_BLOWUP: u32 = 3;

/// Coset shift `g = 7` so evaluation domain `g * <omega>` is disjoint from trace subgroup `<omega>`.
pub const FRI_COSET_SHIFT: Fp = Fp(GENERATOR);

/// Number of FRI queries (`28 * 3 = 84` bits from queries + `16`-bit PoW grinding = `100`-bit PQ soundness).
pub const FRI_NUM_QUERIES: usize = 28;

/// Maximum supported LDE domain log-size (`2^14 = 16,384` elements; supports traces up to `2,048` rows).
pub const FRI_MAX_LOG_DOMAIN: usize = 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FriError {
    InvalidDomainSize,
    InvalidLayerCount,
    InvalidQueryCount,
    InvalidMerklePath,
    FoldingMismatch,
    FinalPolyMismatch,
    PowGrindingFailed,
}

/// Pure SHA-256 Fiat-Shamir transcript (`no_std`, identical on host and Solana sBPF via `sol_sha256`).
#[derive(Clone, Debug)]
pub struct Sha256Transcript {
    state: [u8; 32],
    counter: u64,
}

impl Sha256Transcript {
    pub fn new<H: Sha256Backend>(domain_sep: &[u8]) -> Self {
        let state = H::hashv(&[b"PQ_FRI_FS_V1", domain_sep]);
        Self { state, counter: 0 }
    }

    #[inline]
    pub fn absorb_bytes<H: Sha256Backend>(&mut self, label: &[u8], data: &[u8]) {
        self.state = H::hashv(&[b"ABSORB", &self.state, label, data]);
        self.counter = 0;
    }

    #[inline]
    pub fn absorb_fp2<H: Sha256Backend>(&mut self, label: &[u8], val: Fp2) {
        let bytes = val.to_le_bytes();
        self.absorb_bytes::<H>(label, &bytes);
    }

    #[inline]
    pub fn squeeze_bytes<H: Sha256Backend>(&mut self, label: &[u8]) -> [u8; 32] {
        let c = self.counter.to_le_bytes();
        self.counter += 1;
        H::hashv(&[b"SQUEEZE", &self.state, label, &c])
    }

    #[inline]
    pub fn squeeze_fp2<H: Sha256Backend>(&mut self, label: &[u8]) -> Fp2 {
        let raw = self.squeeze_bytes::<H>(label);
        let mut b = [0u8; 16];
        b.copy_from_slice(&raw[..16]);
        Fp2::from_le_bytes_mod(b)
    }

    #[inline]
    pub fn squeeze_index<H: Sha256Backend>(&mut self, label: &[u8], domain_size: usize) -> usize {
        let raw = self.squeeze_bytes::<H>(label);
        let mut b = [0u8; 8];
        b.copy_from_slice(&raw[..8]);
        (u64::from_le_bytes(b) as usize) & (domain_size - 1)
    }
}

/// Hash a pair of `Fp2` evaluations (`32` bytes) as a FRI Merkle leaf using `Sha256Backend`.
#[inline]
pub fn hash_fri_leaf<H: Sha256Backend>(left_val: Fp2, right_val: Fp2) -> [u8; 32] {
    let a = left_val.to_le_bytes();
    let b = right_val.to_le_bytes();
    H::hashv(&[b"PQ_FRI_LEAF_V1", &a, &b])
}

/// Hash two 32-byte FRI Merkle child digests.
#[inline]
pub fn hash_fri_node<H: Sha256Backend>(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    H::hashv(&[b"PQ_FRI_NODE_V1", left, right])
}

/// Verify a SHA-256 Merkle path of dynamic depth `siblings.len()` (`no_std`, zero allocations).
#[inline]
pub fn verify_fri_merkle_path<H: Sha256Backend>(
    leaf_digest: [u8; 32],
    mut idx: usize,
    siblings: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    let mut cur = leaf_digest;
    let mut i = 0;
    while i < siblings.len() {
        cur = if (idx & 1) == 0 {
            hash_fri_node::<H>(&cur, &siblings[i])
        } else {
            hash_fri_node::<H>(&siblings[i], &cur)
        };
        idx >>= 1;
        i += 1;
    }
    ct_eq_32(&cur, expected_root)
}

/// Single FRI 2-to-1 degree-halving fold at pair `(x, -x)` with challenge `beta in Fp2`:
/// `f_next(x^2) = (f(x) + f(-x))/2 + beta * (f(x) - f(-x)) / (2 * x)`
#[inline]
pub fn fri_fold_pair(f_pos: Fp2, f_neg: Fp2, x: Fp, beta: Fp2) -> Fp2 {
    let inv2 = Fp::new(2).inv().unwrap();
    let even = f_pos.add(f_neg).mul_base(inv2);
    let odd_num = f_pos.sub(f_neg);
    let inv_2x = x.add(x).inv().unwrap();
    let odd = odd_num.mul_base(inv_2x);
    even.add(beta.mul(odd))
}

/// One decommitted FRI folding step inside a query.
#[cfg(feature = "std")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriLayerOpening {
    pub f_pos: Fp2,
    pub f_neg: Fp2,
    pub siblings: Vec<[u8; 32]>,
}

/// Complete pure hash-based FRI low-degree proof.
#[cfg(feature = "std")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriProof {
    pub log_domain: u32,
    pub layer_roots: Vec<[u8; 32]>,
    pub final_value: Fp2,
    pub pow_nonce: u64,
    /// `queries[q][layer]` contains the pair `(f(x), f(-x))` and its SHA-256 Merkle path.
    pub queries: Vec<Vec<FriLayerOpening>>,
}

#[cfg(feature = "std")]
fn build_merkle_tree<H: Sha256Backend>(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    assert!(leaves.len().is_power_of_two());
    let mut levels = Vec::new();
    levels.push(leaves.to_vec());
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            next.push(hash_fri_node::<H>(&pair[0], &pair[1]));
        }
        levels.push(next);
    }
    levels
}

#[cfg(feature = "std")]
fn extract_merkle_path(levels: &[Vec<[u8; 32]>], mut idx: usize) -> Vec<[u8; 32]> {
    let mut path = Vec::with_capacity(levels.len() - 1);
    for level in &levels[..levels.len() - 1] {
        path.push(level[idx ^ 1]);
        idx >>= 1;
    }
    path
}

/// Generate a pure hash-based FRI proof that `evals` (over `FRI_COSET_SHIFT * <omega_domain>`)
/// corresponds to a polynomial of degree `< evals.len() / FRI_BLOWUP`.
#[cfg(feature = "std")]
pub fn fri_prove<H: Sha256Backend>(
    transcript: &mut Sha256Transcript,
    initial_evals: Vec<Fp2>,
    num_queries: usize,
    pow_bits: u32,
) -> Result<FriProof, FriError> {
    let domain_size = initial_evals.len();
    if !domain_size.is_power_of_two() || domain_size < FRI_BLOWUP * 2 {
        return Err(FriError::InvalidDomainSize);
    }
    let log_domain = domain_size.trailing_zeros();
    let num_layers = (log_domain - FRI_LOG_BLOWUP) as usize;

    let mut layer_evals: Vec<Vec<Fp2>> = Vec::with_capacity(num_layers);
    let mut layer_trees: Vec<Vec<Vec<[u8; 32]>>> = Vec::with_capacity(num_layers);
    let mut layer_roots: Vec<[u8; 32]> = Vec::with_capacity(num_layers);

    let mut cur = initial_evals;
    let mut cur_shift = FRI_COSET_SHIFT;
    let mut cur_log = log_domain;

    for layer in 0..num_layers {
        let half = cur.len() / 2;
        // Commit pairs `(cur[i], cur[i + half])` as leaves so each query opens both in 1 Merkle path!
        let mut leaves = Vec::with_capacity(half);
        for i in 0..half {
            leaves.push(hash_fri_leaf::<H>(cur[i], cur[i + half]));
        }
        let tree = build_merkle_tree::<H>(&leaves);
        let root = tree.last().unwrap()[0];
        transcript.absorb_bytes::<H>(&[b'R', layer as u8], &root);
        let beta = transcript.squeeze_fp2::<H>(&[b'B', layer as u8]);

        let omega = Fp::two_adic_root(cur_log);
        let mut next = Vec::with_capacity(half);
        let mut x = cur_shift;
        for i in 0..half {
            next.push(fri_fold_pair(cur[i], cur[i + half], x, beta));
            x = x.mul(omega);
        }

        layer_evals.push(cur);
        layer_trees.push(tree);
        layer_roots.push(root);

        cur = next;
        cur_shift = cur_shift.square();
        cur_log -= 1;
    }

    // After `log_domain - log_blowup` foldings, remaining polynomial has degree 0 (constant on all `FRI_BLOWUP` points)
    let final_value = cur[0];
    transcript.absorb_fp2::<H>(b"FINAL", final_value);

    // Proof-of-work grinding for extra Fiat-Shamir soundness (reduces query count & on-chain CUs)
    let pow_seed = transcript.squeeze_bytes::<H>(b"POW_SEED");
    let mut pow_nonce = 0u64;
    if pow_bits > 0 {
        let mask = (1u64 << pow_bits) - 1;
        loop {
            let h = H::hashv(&[b"PQ_FRI_POW_V1", &pow_seed, &pow_nonce.to_le_bytes()]);
            let mut top = [0u8; 8];
            top.copy_from_slice(&h[..8]);
            if (u64::from_le_bytes(top) & mask) == 0 {
                break;
            }
            pow_nonce += 1;
        }
    }
    transcript.absorb_bytes::<H>(b"POW_NONCE", &pow_nonce.to_le_bytes());

    // Open `num_queries` pseudo-random folding chains
    let mut queries = Vec::with_capacity(num_queries);
    for q in 0..num_queries {
        let mut pos = transcript.squeeze_index::<H>(&[b'Q', q as u8], domain_size);
        let mut openings = Vec::with_capacity(num_layers);
        for layer in 0..num_layers {
            let n = layer_evals[layer].len();
            let half = n / 2;
            let pair_idx = pos % half;
            let f_pos = layer_evals[layer][pair_idx];
            let f_neg = layer_evals[layer][pair_idx + half];
            let siblings = extract_merkle_path(&layer_trees[layer], pair_idx);
            openings.push(FriLayerOpening {
                f_pos,
                f_neg,
                siblings,
            });
            pos = pair_idx;
        }
        queries.push(openings);
    }

    Ok(FriProof {
        log_domain,
        layer_roots,
        final_value,
        pow_nonce,
        queries,
    })
}

/// Zero-allocation-friendly pure hash-based FRI verifier (returns total SHA-256 calls for CU benchmarking).
#[cfg(feature = "std")]
pub fn fri_verify<H: Sha256Backend>(
    transcript: &mut Sha256Transcript,
    proof: &FriProof,
    expected_queries: usize,
    pow_bits: u32,
) -> Result<u32, FriError> {
    if proof.log_domain <= FRI_LOG_BLOWUP || (proof.log_domain as usize) > FRI_MAX_LOG_DOMAIN {
        return Err(FriError::InvalidDomainSize);
    }
    let num_layers = (proof.log_domain - FRI_LOG_BLOWUP) as usize;
    if proof.layer_roots.len() != num_layers {
        return Err(FriError::InvalidLayerCount);
    }
    if proof.queries.len() != expected_queries {
        return Err(FriError::InvalidQueryCount);
    }

    let mut hash_calls = 0u32;
    let mut betas = [Fp2::ZERO; FRI_MAX_LOG_DOMAIN];
    for layer in 0..num_layers {
        transcript.absorb_bytes::<H>(&[b'R', layer as u8], &proof.layer_roots[layer]);
        betas[layer] = transcript.squeeze_fp2::<H>(&[b'B', layer as u8]);
        hash_calls += 2;
    }

    transcript.absorb_fp2::<H>(b"FINAL", proof.final_value);
    let pow_seed = transcript.squeeze_bytes::<H>(b"POW_SEED");
    hash_calls += 2;

    if pow_bits > 0 {
        let mask = (1u64 << pow_bits) - 1;
        let h = H::hashv(&[b"PQ_FRI_POW_V1", &pow_seed, &proof.pow_nonce.to_le_bytes()]);
        hash_calls += 1;
        let mut top = [0u8; 8];
        top.copy_from_slice(&h[..8]);
        if (u64::from_le_bytes(top) & mask) != 0 {
            return Err(FriError::PowGrindingFailed);
        }
    }
    transcript.absorb_bytes::<H>(b"POW_NONCE", &proof.pow_nonce.to_le_bytes());
    hash_calls += 1;

    let domain_size = 1usize << proof.log_domain;
    for q in 0..expected_queries {
        if proof.queries[q].len() != num_layers {
            return Err(FriError::InvalidLayerCount);
        }
        let mut pos = transcript.squeeze_index::<H>(&[b'Q', q as u8], domain_size);
        hash_calls += 1;

        let mut cur_shift = FRI_COSET_SHIFT;
        let mut cur_log = proof.log_domain;
        let mut expected_from_prev: Option<Fp2> = None;

        for layer in 0..num_layers {
            let n = 1usize << cur_log;
            let half = n / 2;
            let pair_idx = pos % half;
            let is_upper = pos >= half;
            let opening = &proof.queries[q][layer];

            let expected_depth = (cur_log - 1) as usize;
            if opening.siblings.len() != expected_depth {
                return Err(FriError::InvalidMerklePath);
            }
            let leaf_digest = hash_fri_leaf::<H>(opening.f_pos, opening.f_neg);
            hash_calls += 1;
            if !verify_fri_merkle_path::<H>(
                leaf_digest,
                pair_idx,
                &opening.siblings,
                &proof.layer_roots[layer],
            ) {
                return Err(FriError::InvalidMerklePath);
            }
            hash_calls += expected_depth as u32;

            // Verify consistency with previous layer's folded value
            if let Some(prev_folded) = expected_from_prev {
                let actual = if is_upper { opening.f_neg } else { opening.f_pos };
                if actual != prev_folded {
                    return Err(FriError::FoldingMismatch);
                }
            }

            let omega = Fp::two_adic_root(cur_log);
            let x = cur_shift.mul(omega.pow(pair_idx as u64));
            let folded = fri_fold_pair(opening.f_pos, opening.f_neg, x, betas[layer]);

            expected_from_prev = Some(folded);
            pos = pair_idx;
            cur_shift = cur_shift.square();
            cur_log -= 1;
        }

        if expected_from_prev != Some(proof.final_value) {
            return Err(FriError::FinalPolyMismatch);
        }
    }

    Ok(hash_calls)
}
