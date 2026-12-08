//! Zero-copy `#[repr(C)]` account layouts for the Pinocchio PQ Privacy Rings program.

use pq_wots_ref::{ROOT_HISTORY_SIZE, TREE_DEPTH, WOTS_CHAINS};

pub const DISC_POOL: [u8; 8] = *b"PQPOOL01";
pub const DISC_WOTS_BUF: [u8; 8] = *b"PQWBUF01";
pub const DISC_NULLIFIER: [u8; 8] = *b"PQNULL01";
pub const DISC_UPGRADE_CFG: [u8; 8] = *b"PQUPGR01";

/// On-chain PQ Privacy Ring shielded pool state (depth-20 SHA-256 Merkle tree + 32-root history).
#[repr(C)]
#[derive(Clone, Debug)]
pub struct PqPrivacyRingPool {
    pub discriminator: [u8; 8],
    pub authority: [u8; 32],
    pub mint: [u8; 32],
    pub vault: [u8; 32],
    pub next_leaf_index: u32,
    pub current_root_index: u8,
    pub bump: u8,
    pub _pad: [u8; 2],
    pub total_shielded_balance: u64,
    pub roots: [[u8; 32]; ROOT_HISTORY_SIZE],
    pub frontier: [[u8; 32]; TREE_DEPTH],
}

impl PqPrivacyRingPool {
    pub const LEN: usize = core::mem::size_of::<Self>();

    /// Zero-copy view over an initialized account buffer.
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
///
/// Each `UploadWotsChunk` verifies its 22–23 hash chains immediately via `sol_sha256` and stores
/// the recovered public key chain endpoints in `recovered_pk_chains`, keeping every transaction
/// well under Solana's 1,232-byte MTU and 200K default CU budget.
#[repr(C)]
#[derive(Clone, Debug)]
pub struct WotsVerificationBuffer {
    pub discriminator: [u8; 8],
    pub owner: [u8; 32],
    pub pk_seed: [u8; 32],
    pub msg_hash: [u8; 32],
    pub expected_pk_hash: [u8; 32],
    pub chunks_mask: u8, // bit 0, 1, 2 -> complete when == 0b111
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

/// Deterministic nullifier marker account (`PDA(["nullifier", pool, nullifier])`).
/// Once initialized (`spent == 1`), any replay attempt is rejected deterministically.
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
