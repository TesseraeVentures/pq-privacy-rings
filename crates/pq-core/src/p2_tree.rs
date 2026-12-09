//! Depth-20 incremental Poseidon2 Merkle tree over Goldilocks (`[Fp; 4]` = 256-bit digests),
//! plus Poseidon2 note commitments and nullifiers for pure hash-based ZK unlinkability.
//!
//! Works in `no_std` (Pinocchio Solana sBPF) and `std` (off-chain prover / SDK).

use pq_wots_ref::Sha256Backend;

use crate::goldilocks::{bytes32_to_fp4, fp4_to_bytes32, Fp};
use crate::poseidon2::{poseidon2_compress, poseidon2_compress_const, poseidon2_hash};

pub const P2_TREE_DEPTH: usize = 20;
pub const P2_ROOT_HISTORY: usize = 32;
pub const P2_MAX_LEAVES: u32 = 1u32 << P2_TREE_DEPTH;

/// Domain separation constants inside the Goldilocks Poseidon2 sponge.
pub const DOM_P2_NOTE: u64 = 0x5051_4E4F_5445_0001; // "PQNOTE\0\1"
pub const DOM_P2_NULLIFIER: u64 = 0x5051_4E55_4C4C_0001; // "PQNULL\0\1"
pub const DOM_P2_PK_BIND: u64 = 0x5051_504B_4249_0001; // "PQPKBI\0\1"

/// Poseidon2 note commitment (`[Fp; 4]`):
/// `Poseidon2(DOM_P2_NOTE, [amount, mint[0..4], pk_hash[0..4], rho[0..4]])`.
pub fn p2_note_commitment<H: Sha256Backend>(
    amount: u64,
    mint: &[u8; 32],
    pk_hash: &[u8; 32],
    rho: &[u8; 32],
) -> [Fp; 4] {
    let m = bytes32_to_fp4(mint);
    let pk = bytes32_to_fp4(pk_hash);
    let r = bytes32_to_fp4(rho);
    let inputs = [
        Fp::new(amount),
        m[0], m[1], m[2], m[3],
        pk[0], pk[1], pk[2], pk[3],
        r[0], r[1], r[2], r[3],
    ];
    poseidon2_hash::<H>(DOM_P2_NOTE, &inputs)
}

/// Poseidon2 nullifier (`[Fp; 4]`):
/// `Poseidon2(DOM_P2_NULLIFIER, [sk_seed[0..4], leaf_index])`.
pub fn p2_nullifier<H: Sha256Backend>(sk_seed: &[u8; 32], leaf_index: u32) -> [Fp; 4] {
    let sk = bytes32_to_fp4(sk_seed);
    let inputs = [sk[0], sk[1], sk[2], sk[3], Fp::new(leaf_index as u64)];
    poseidon2_hash::<H>(DOM_P2_NULLIFIER, &inputs)
}

const fn compute_p2_zero_hashes() -> [[Fp; 4]; P2_TREE_DEPTH] {
    let mut zeros = [[Fp::ZERO; 4]; P2_TREE_DEPTH];
    let mut lvl = 1;
    while lvl < P2_TREE_DEPTH {
        zeros[lvl] = poseidon2_compress_const(zeros[lvl - 1], zeros[lvl - 1]);
        lvl += 1;
    }
    zeros
}

/// Compile-time depth-20 empty subtree Poseidon2 digests (0 runtime CUs on Solana sBPF).
pub const P2_ZERO_HASHES: [[Fp; 4]; P2_TREE_DEPTH] = compute_p2_zero_hashes();

/// Compile-time empty depth-20 Poseidon2 Merkle root (0 runtime CUs on Solana sBPF).
pub const P2_EMPTY_ROOT: [Fp; 4] =
    poseidon2_compress_const(P2_ZERO_HASHES[P2_TREE_DEPTH - 1], P2_ZERO_HASHES[P2_TREE_DEPTH - 1]);

/// Return precomputed depth-20 empty subtree Poseidon2 digests.
#[inline(always)]
pub fn p2_zero_hashes<H: Sha256Backend>() -> [[Fp; 4]; P2_TREE_DEPTH] {
    P2_ZERO_HASHES
}

#[inline(always)]
pub fn p2_empty_root<H: Sha256Backend>() -> [Fp; 4] {
    P2_EMPTY_ROOT
}

/// Verify a depth-20 Poseidon2 Merkle authentication path (used by prover witness checker & tests).
pub fn p2_verify_merkle_path<H: Sha256Backend>(
    leaf: [Fp; 4],
    leaf_index: u32,
    siblings: &[[Fp; 4]; P2_TREE_DEPTH],
    expected_root: [Fp; 4],
) -> bool {
    if leaf_index >= P2_MAX_LEAVES {
        return false;
    }
    let mut cur = leaf;
    let mut idx = leaf_index;
    let mut lvl = 0;
    while lvl < P2_TREE_DEPTH {
        cur = if (idx & 1) == 0 {
            poseidon2_compress::<H>(cur, siblings[lvl])
        } else {
            poseidon2_compress::<H>(siblings[lvl], cur)
        };
        idx >>= 1;
        lvl += 1;
    }
    cur == expected_root
}

/// On-chain-compatible depth-20 incremental Poseidon2 Merkle tree with 32-root history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poseidon2MerkleTree {
    pub next_leaf_index: u32,
    pub current_root_index: u8,
    pub roots: [[Fp; 4]; P2_ROOT_HISTORY],
    pub frontier: [[Fp; 4]; P2_TREE_DEPTH],
}

impl Poseidon2MerkleTree {
    pub fn new<H: Sha256Backend>() -> Self {
        let mut roots = [[Fp::ZERO; 4]; P2_ROOT_HISTORY];
        roots[0] = p2_empty_root::<H>();
        Self {
            next_leaf_index: 0,
            current_root_index: 0,
            roots,
            frontier: [[Fp::ZERO; 4]; P2_TREE_DEPTH],
        }
    }

    pub fn current_root(&self) -> [Fp; 4] {
        self.roots[self.current_root_index as usize]
    }

    pub fn current_root_bytes(&self) -> [u8; 32] {
        fp4_to_bytes32(&self.current_root())
    }

    pub fn is_known_root(&self, root: [Fp; 4]) -> bool {
        let mut found = false;
        let mut i = 0;
        while i < P2_ROOT_HISTORY {
            if self.roots[i] == root {
                found = true;
            }
            i += 1;
        }
        found
    }

    pub fn insert<H: Sha256Backend>(&mut self, leaf: [Fp; 4]) -> Option<(u32, [Fp; 4])> {
        if self.next_leaf_index >= P2_MAX_LEAVES {
            return None;
        }
        let zeros = p2_zero_hashes::<H>();
        let leaf_index = self.next_leaf_index;
        let mut cur = leaf;
        let mut idx = leaf_index;
        let mut lvl = 0;
        while lvl < P2_TREE_DEPTH {
            if (idx & 1) == 0 {
                self.frontier[lvl] = cur;
                cur = poseidon2_compress::<H>(cur, zeros[lvl]);
            } else {
                cur = poseidon2_compress::<H>(self.frontier[lvl], cur);
            }
            idx >>= 1;
            lvl += 1;
        }
        self.next_leaf_index = leaf_index + 1;
        self.current_root_index = ((self.current_root_index as usize + 1) % P2_ROOT_HISTORY) as u8;
        self.roots[self.current_root_index as usize] = cur;
        Some((leaf_index, cur))
    }
}
