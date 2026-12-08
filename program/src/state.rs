//! Zero-copy `#[repr(C)]` account layouts for the Pinocchio PQ Privacy Rings program.

use pq_core::fri::FRI_NUM_QUERIES;
use pq_core::goldilocks::Fp;
use pq_core::p2_tree::{P2_ROOT_HISTORY, P2_TREE_DEPTH};
use pq_core::spend_stark::VerifiedStarkHeader;
use pq_wots_ref::{ROOT_HISTORY_SIZE, TREE_DEPTH, WOTS_CHAINS};

use crate::wire::{STARK_HEADER_BYTES, STARK_QUERY_BYTES};

pub const DISC_POOL: [u8; 8] = *b"PQPOOL01";
pub const DISC_WOTS_BUF: [u8; 8] = *b"PQWBUF01";
pub const DISC_STARK_BUF: [u8; 8] = *b"PQSTKB01";
pub const DISC_NULLIFIER: [u8; 8] = *b"PQNULL01";
pub const DISC_UPGRADE_CFG: [u8; 8] = *b"PQUPGR01";

/// On-chain PQ Privacy Ring shielded pool state holding BOTH:
/// 1. Depth-20 SHA-256 incremental Merkle frontier (32-root history) for direct WOTS+ spends
/// 2. Depth-20 Poseidon2 incremental Merkle frontier (32-root history) for unlinkable hash-STARK spends
#[repr(C)]
#[derive(Clone, Debug)]
pub struct PqPrivacyRingPool {
    pub discriminator: [u8; 8],
    pub authority: [u8; 32],
    pub mint: [u8; 32],
    pub vault: [u8; 32],
    pub next_leaf_index: u32,
    pub current_root_index: u8,
    pub p2_current_root_index: u8,
    pub bump: u8,
    pub _pad: u8,
    pub p2_next_leaf_index: u32,
    pub _pad2: u32,
    pub total_shielded_balance: u64,
    pub roots: [[u8; 32]; ROOT_HISTORY_SIZE],
    pub frontier: [[u8; 32]; TREE_DEPTH],
    pub p2_roots: [[Fp; 4]; P2_ROOT_HISTORY],
    pub p2_frontier: [[Fp; 4]; P2_TREE_DEPTH],
}

impl PqPrivacyRingPool {
    pub const LEN: usize = core::mem::size_of::<Self>();

    #[inline]
    pub fn from_bytes_mut(data: &mut [u8]) -> Option<&mut Self> {
        if data.len() < Self::LEN {
            return None;
        }
        let ptr = data.as_mut_ptr();
        if (ptr as usize) % core::mem::align_of::<Self>() != 0 {
            return None;
        }
        Some(unsafe { &mut *(ptr as *mut Self) })
    }
}

/// Chunked Winternitz WOTS+ verification buffer (`3` transactions x `<= 736B` each).
#[repr(C)]
#[derive(Clone, Debug)]
pub struct WotsVerificationBuffer {
    pub discriminator: [u8; 8],
    pub owner: [u8; 32],
    pub pk_seed: [u8; 32],
    pub msg_hash: [u8; 32],
    pub expected_pk_hash: [u8; 32],
    pub chunks_mask: u8,
    pub verified: u8,
    pub _pad: [u8; 6],
    pub recovered_pk_chains: [[u8; 32]; WOTS_CHAINS],
}

impl WotsVerificationBuffer {
    pub const LEN: usize = core::mem::size_of::<Self>();
    pub const ALL_CHUNKS_MASK: u8 = 0b111;

    #[inline]
    pub fn from_bytes_mut(data: &mut [u8]) -> Option<&mut Self> {
        if data.len() < Self::LEN {
            return None;
        }
        let ptr = data.as_mut_ptr();
        if (ptr as usize) % core::mem::align_of::<Self>() != 0 {
            return None;
        }
        Some(unsafe { &mut *(ptr as *mut Self) })
    }
}

/// Incremental pure hash-based FRI-STARK verification buffer (`UploadStarkHeaderChunk` +
/// `UploadStarkQueryChunk`).
///
/// Every transaction stays strictly under Solana's 1,232-byte legacy MTU (`<= 768B` per chunk):
/// - Header uploaded in 2 chunks (`656B` each) -> OOD AIR identity verified immediately on chunk 1
/// - Each of 28 FRI queries uploaded in 5 chunks (`<= 768B`) -> verified immediately on chunk 4
#[repr(C)]
#[derive(Clone, Debug)]
pub struct StarkVerificationBuffer {
    pub discriminator: [u8; 8],
    pub owner: [u8; 32],
    pub pool: [u8; 32],
    pub merkle_root: [Fp; 4],
    pub nullifier: [Fp; 4],
    pub out1_commitment: [Fp; 4],
    pub out2_commitment: [Fp; 4],
    pub withdraw_amount: u64,
    pub relayer_fee: u64,
    pub spend_msg_hash: [u8; 32],
    pub verified_queries_mask: u32,
    pub header_chunks_mask: u8, // 0b11 when both 656B header chunks uploaded & verified
    pub header_verified: u8,
    pub active_query_idx: u8,
    pub query_chunks_mask: u8, // 0b11111 when all 5 chunks of active_query_idx uploaded
    pub finalized: u8,
    pub _pad: [u8; 7],
    pub header: VerifiedStarkHeader,
    pub header_staging: [u8; STARK_HEADER_BYTES],
    pub query_staging: [u8; STARK_QUERY_BYTES],
}

impl StarkVerificationBuffer {
    pub const LEN: usize = core::mem::size_of::<Self>();
    pub const ALL_QUERIES_MASK: u32 = (1u32 << FRI_NUM_QUERIES) - 1;
    pub const ALL_HEADER_CHUNKS_MASK: u8 = 0b11;
    pub const ALL_QUERY_CHUNKS_MASK: u8 = 0b11111;

    #[inline]
    pub fn from_bytes_mut(data: &mut [u8]) -> Option<&mut Self> {
        if data.len() < Self::LEN {
            return None;
        }
        let ptr = data.as_mut_ptr();
        if (ptr as usize) % core::mem::align_of::<Self>() != 0 {
            return None;
        }
        Some(unsafe { &mut *(ptr as *mut Self) })
    }
}

/// Deterministic nullifier marker account (`PDA(["nullifier", pool, nullifier])`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SpentNullifier {
    pub discriminator: [u8; 8],
    pub nullifier: [u8; 32],
    pub spent_slot: u64,
    pub spent: u8,
    pub _pad: [u8; 7],
}

impl SpentNullifier {
    pub const LEN: usize = core::mem::size_of::<Self>();

    #[inline]
    pub fn from_bytes_mut(data: &mut [u8]) -> Option<&mut Self> {
        if data.len() < Self::LEN {
            return None;
        }
        let ptr = data.as_mut_ptr();
        if (ptr as usize) % core::mem::align_of::<Self>() != 0 {
            return None;
        }
        Some(unsafe { &mut *(ptr as *mut Self) })
    }
}

/// Operational PQ upgrade authority & optional `Ed25519-PoKoS` seed recovery commitment.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PqUpgradeAuthorityConfig {
    pub discriminator: [u8; 8],
    pub program_id: [u8; 32],
    pub pq_multisig_authority: [u8; 32],
    pub emergency_timelock_slots: u64,
    pub seed_pokos_recovery_hash: [u8; 32],
}

impl PqUpgradeAuthorityConfig {
    pub const LEN: usize = core::mem::size_of::<Self>();

    #[inline]
    pub fn from_bytes_mut(data: &mut [u8]) -> Option<&mut Self> {
        if data.len() < Self::LEN {
            return None;
        }
        let ptr = data.as_mut_ptr();
        if (ptr as usize) % core::mem::align_of::<Self>() != 0 {
            return None;
        }
        Some(unsafe { &mut *(ptr as *mut Self) })
    }
}
