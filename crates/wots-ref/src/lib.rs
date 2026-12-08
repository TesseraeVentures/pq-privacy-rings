//! Reference `no_std` hash-based post-quantum primitives for **PQ Privacy Rings**:
//! - Domain-separated SHA-256 backend trait (`Sha256Backend`) matching Solana's `sol_sha256` syscall
//! - Winternitz One-Time Signatures (`WOTS+`, `w = 16`, 64 message + 3 checksum = 67 SHA-256 chains)
//! - 3-chunk MTU-safe upload & incremental chain verification (`23 + 22 + 22 = 67` chains)
//! - Note commitments (`PQ_NOTE_V1`), nullifiers (`PQ_NF_V1`), and depth-20 incremental SHA-256 Merkle tree
//!
//! Licensed under MIT OR Apache-2.0 (see repository `LICENSING.md`).

#![cfg_attr(not(feature = "std"), no_std)]

pub mod hash;
pub mod tree;
pub mod wots;

pub use hash::{HostSha256, Sha256Backend};
pub use tree::{
    compute_note_commitment, compute_nullifier, compute_spend_message_hash, hash_merkle_node,
    verify_merkle_path, zero_hashes, IncrementalMerkleTree, ROOT_HISTORY_SIZE, TREE_DEPTH,
};
pub use wots::{
    compute_digits, verify_wots_chunk, verify_wots_full, wots_chain, wots_keygen, wots_pk_hash,
    wots_sign, WotsError, WotsKeypair, WotsSignature, WOTS_CHAINS, WOTS_CHUNK_RANGES, WOTS_LEN1,
    WOTS_LEN2, WOTS_MAX_STEP, WOTS_NUM_CHUNKS, WOTS_W,
};
