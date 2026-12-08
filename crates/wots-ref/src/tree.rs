//! Note commitments, nullifiers, spend message digests, and depth-20 incremental SHA-256 Merkle tree.

use crate::hash::{
    ct_eq_32, Sha256Backend, DOMAIN_MERKLE_NODE, DOMAIN_NOTE, DOMAIN_NULLIFIER, DOMAIN_SPEND_MSG,
};

pub const TREE_DEPTH: usize = 20;
pub const ROOT_HISTORY_SIZE: usize = 32;
pub const MAX_LEAVES: u32 = 1u32 << TREE_DEPTH;

/// Note commitment: `SHA256("PQ_NOTE_V1" || amount_le || asset_mint || pk_hash || rho)`.
#[inline]
pub fn compute_note_commitment<H: Sha256Backend>(
    amount: u64,
    asset_mint: &[u8; 32],
    pk_hash: &[u8; 32],
    rho: &[u8; 32],
) -> [u8; 32] {
    let amt = amount.to_le_bytes();
    H::hashv(&[DOMAIN_NOTE, &amt, asset_mint, pk_hash, rho])
}

/// Deterministic nullifier: `SHA256("PQ_NF_V1" || sk_seed || leaf_index_le)`.
#[inline]
pub fn compute_nullifier<H: Sha256Backend>(sk_seed: &[u8; 32], leaf_index: u32) -> [u8; 32] {
    let idx = leaf_index.to_le_bytes();
    H::hashv(&[DOMAIN_NULLIFIER, sk_seed, &idx])
}

/// Canonical WOTS+ spend authorization digest binding every state transition parameter:
/// `SHA256("PQ_SPEND_V1" || pool || root || nullifier || out1 || out2 || recipient || withdraw_amount_le || sealed_notes_hash || relayer || relayer_fee_le || expiry_slot_le)`.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn compute_spend_message_hash<H: Sha256Backend>(
    pool: &[u8; 32],
    root: &[u8; 32],
    nullifier: &[u8; 32],
    out_commitment_1: &[u8; 32],
    out_commitment_2: &[u8; 32],
    recipient: &[u8; 32],
    withdraw_amount: u64,
    sealed_notes_hash: &[u8; 32],
    relayer: &[u8; 32],
    relayer_fee: u64,
    expiry_slot: u64,
) -> [u8; 32] {
    let w_amt = withdraw_amount.to_le_bytes();
    let r_fee = relayer_fee.to_le_bytes();
    let exp = expiry_slot.to_le_bytes();
    H::hashv(&[
        DOMAIN_SPEND_MSG,
        pool,
        root,
        nullifier,
        out_commitment_1,
        out_commitment_2,
        recipient,
        &w_amt,
        sealed_notes_hash,
        relayer,
        &r_fee,
        &exp,
    ])
}

/// Merkle internal node hash: `SHA256("PQ_NODE_V1" || left || right)`.
#[inline]
pub fn hash_merkle_node<H: Sha256Backend>(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    H::hashv(&[DOMAIN_MERKLE_NODE, left, right])
}

/// Precompute empty subtree hashes for levels `0..TREE_DEPTH`.
pub fn zero_hashes<H: Sha256Backend>() -> [[u8; 32]; TREE_DEPTH] {
    let mut zeros = [[0u8; 32]; TREE_DEPTH];
    let mut level = 1;
    while level < TREE_DEPTH {
        zeros[level] = hash_merkle_node::<H>(&zeros[level - 1], &zeros[level - 1]);
        level += 1;
    }
    zeros
}

/// Compute the initial empty Merkle root for a depth-20 tree.
pub fn empty_root<H: Sha256Backend>() -> [u8; 32] {
    let zeros = zero_hashes::<H>();
    hash_merkle_node::<H>(&zeros[TREE_DEPTH - 1], &zeros[TREE_DEPTH - 1])
}

/// Verify a depth-20 SHA-256 Merkle authentication path against `expected_root`.
pub fn verify_merkle_path<H: Sha256Backend>(
    leaf: &[u8; 32],
    leaf_index: u32,
    siblings: &[[u8; 32]; TREE_DEPTH],
    expected_root: &[u8; 32],
) -> bool {
    if leaf_index >= MAX_LEAVES {
        return false;
    }
    let mut cur = *leaf;
    let mut idx = leaf_index;
    let mut level = 0;
    while level < TREE_DEPTH {
        cur = if (idx & 1) == 0 {
            hash_merkle_node::<H>(&cur, &siblings[level])
        } else {
            hash_merkle_node::<H>(&siblings[level], &cur)
        };
        idx >>= 1;
        level += 1;
    }
    ct_eq_32(&cur, expected_root)
}

/// Fixed-size on-chain incremental SHA-256 Merkle frontier with 32-root rolling history.
/// Mirrors `PqPrivacyRingPool`'s on-chain byte layout exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncrementalMerkleTree {
    pub next_leaf_index: u32,
    pub current_root_index: u8,
    pub roots: [[u8; 32]; ROOT_HISTORY_SIZE],
    pub frontier: [[u8; 32]; TREE_DEPTH],
}

impl IncrementalMerkleTree {
    pub fn new<H: Sha256Backend>() -> Self {
        let mut roots = [[0u8; 32]; ROOT_HISTORY_SIZE];
        roots[0] = empty_root::<H>();
        Self {
            next_leaf_index: 0,
            current_root_index: 0,
            roots,
            frontier: [[0u8; 32]; TREE_DEPTH],
        }
    }

    #[inline]
    pub fn current_root(&self) -> [u8; 32] {
        self.roots[self.current_root_index as usize]
    }

    /// Check whether `root` exists in the 32-root rolling history (constant-time scan).
    pub fn is_known_root(&self, root: &[u8; 32]) -> bool {
        let mut found = false;
        let mut i = 0;
        while i < ROOT_HISTORY_SIZE {
            found |= ct_eq_32(&self.roots[i], root);
            i += 1;
        }
        found
    }

    /// Insert one leaf commitment and return `(leaf_index, new_root)`.
    pub fn insert<H: Sha256Backend>(&mut self, leaf: [u8; 32]) -> Option<(u32, [u8; 32])> {
        if self.next_leaf_index >= MAX_LEAVES {
            return None;
        }
        let zeros = zero_hashes::<H>();
        let leaf_index = self.next_leaf_index;
        let mut cur = leaf;
        let mut idx = leaf_index;
        let mut level = 0;
        while level < TREE_DEPTH {
            if (idx & 1) == 0 {
                self.frontier[level] = cur;
                cur = hash_merkle_node::<H>(&cur, &zeros[level]);
            } else {
                cur = hash_merkle_node::<H>(&self.frontier[level], &cur);
            }
            idx >>= 1;
            level += 1;
        }
        self.next_leaf_index = leaf_index + 1;
        self.current_root_index = ((self.current_root_index as usize + 1) % ROOT_HISTORY_SIZE) as u8;
        self.roots[self.current_root_index as usize] = cur;
        Some((leaf_index, cur))
    }
}
