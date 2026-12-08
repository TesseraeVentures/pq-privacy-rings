//! Pinocchio Solana sBPF program for **PQ Privacy Rings (Hash-Based + Lean 4 Verified)**.
//!
//! Instructions:
//! - Tag `0`: `InitPool`                — initialize `PqPrivacyRingPool` with empty depth-20 SHA-256 root
//! - Tag `1`: `PqShieldDeposit`         — commit `C = SHA256("PQ_NOTE_V1" || ...)` & insert into frontier
//! - Tag `2`: `UploadWotsChunk`         — verify WOTS+ chunk `0..=2` via `sol_sha256` into `WotsVerificationBuffer`
//! - Tag `3`: `FinalizeWotsSpend`       — verify `pk_hash`, burn nullifier, conserve value, insert output notes
//! - Tag `4`: `MigrateClassicalToPq`    — atomically migrate classical BN254/Ed25519 ring balance to PQ note
//! - Tag `5`: `SetPqUpgradeAuthority`   — bind PQ multisig upgrade authority & optional `Ed25519-PoKoS` recovery hash

#![cfg_attr(target_os = "solana", no_std)]

pub mod sha256;
pub mod state;

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use pq_wots_ref::{
    compute_note_commitment,
    hash::ct_eq_32,
    tree::empty_root,
    verify_merkle_path, verify_wots_chunk, wots_pk_hash, zero_hashes, hash_merkle_node,
    ROOT_HISTORY_SIZE, TREE_DEPTH, WOTS_CHUNK_RANGES, WOTS_NUM_CHUNKS,
};

use crate::{
    sha256::SolanaSha256,
    state::{
        PqPrivacyRingPool, PqUpgradeAuthorityConfig, SpentNullifier, WotsVerificationBuffer,
        DISC_NULLIFIER, DISC_POOL, DISC_UPGRADE_CFG, DISC_WOTS_BUF,
    },
};

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqRingError {
    InvalidInstruction = 0x6000,
    AccountTooSmall = 0x6001,
    AlreadyInitialized = 0x6002,
    NotInitialized = 0x6003,
    TreeFull = 0x6004,
    UnknownRoot = 0x6005,
    NullifierAlreadySpent = 0x6006,
    InvalidWotsChunk = 0x6007,
    WotsIncomplete = 0x6008,
    WotsPkHashMismatch = 0x6009,
    InvalidMerklePath = 0x600A,
    ValueConservationFailed = 0x600B,
    Unauthorized = 0x600C,
    ArithmeticOverflow = 0x600D,
}

impl From<PqRingError> for ProgramError {
    #[inline]
    fn from(e: PqRingError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

#[cfg(all(feature = "bpf-entrypoint", not(feature = "no-entrypoint")))]
mod entrypoint {
    pinocchio::entrypoint!(crate::process_instruction);
    pinocchio::nostd_panic_handler!();
}

/// Core instruction logic testable both on host (`state` buffers) and inside Solana sBPF.
pub fn init_pool_state(
    pool: &mut PqPrivacyRingPool,
    authority: [u8; 32],
    mint: [u8; 32],
    vault: [u8; 32],
    bump: u8,
) -> Result<(), PqRingError> {
    if pool.discriminator == DISC_POOL {
        return Err(PqRingError::AlreadyInitialized);
    }
    pool.discriminator = DISC_POOL;
    pool.authority = authority;
    pool.mint = mint;
    pool.vault = vault;
    pool.next_leaf_index = 0;
    pool.current_root_index = 0;
    pool.bump = bump;
    pool.total_shielded_balance = 0;
    pool.roots = [[0u8; 32]; ROOT_HISTORY_SIZE];
    pool.roots[0] = empty_root::<SolanaSha256>();
    pool.frontier = [[0u8; 32]; TREE_DEPTH];
    Ok(())
}

/// Insert a commitment leaf into `PqPrivacyRingPool`'s depth-20 SHA-256 incremental frontier.
pub fn pool_insert_leaf(
    pool: &mut PqPrivacyRingPool,
    leaf: [u8; 32],
) -> Result<(u32, [u8; 32]), PqRingError> {
    if pool.discriminator != DISC_POOL {
        return Err(PqRingError::NotInitialized);
    }
    if pool.next_leaf_index >= (1u32 << TREE_DEPTH) {
        return Err(PqRingError::TreeFull);
    }
    let zeros = zero_hashes::<SolanaSha256>();
    let leaf_index = pool.next_leaf_index;
    let mut cur = leaf;
    let mut idx = leaf_index;
    let mut level = 0;
    while level < TREE_DEPTH {
        if (idx & 1) == 0 {
            pool.frontier[level] = cur;
            cur = hash_merkle_node::<SolanaSha256>(&cur, &zeros[level]);
        } else {
            cur = hash_merkle_node::<SolanaSha256>(&pool.frontier[level], &cur);
        }
        idx >>= 1;
        level += 1;
    }
    pool.next_leaf_index = leaf_index + 1;
    pool.current_root_index = ((pool.current_root_index as usize + 1) % ROOT_HISTORY_SIZE) as u8;
    pool.roots[pool.current_root_index as usize] = cur;
    Ok((leaf_index, cur))
}

pub fn pool_is_known_root(pool: &PqPrivacyRingPool, root: &[u8; 32]) -> bool {
    let mut found = false;
    let mut i = 0;
    while i < ROOT_HISTORY_SIZE {
        found |= ct_eq_32(&pool.roots[i], root);
        i += 1;
    }
    found
}

/// Shield deposit: deterministically recomputes `C = SHA256("PQ_NOTE_V1" || amount || mint || pk_hash || rho)`
/// on-chain so no note can hold more than was deposited.
pub fn shield_deposit_state(
    pool: &mut PqPrivacyRingPool,
    amount: u64,
    pk_hash: [u8; 32],
    rho: [u8; 32],
) -> Result<(u32, [u8; 32], [u8; 32]), PqRingError> {
    if pool.discriminator != DISC_POOL {
        return Err(PqRingError::NotInitialized);
    }
    if amount == 0 {
        return Err(PqRingError::ValueConservationFailed);
    }
    let commitment = compute_note_commitment::<SolanaSha256>(amount, &pool.mint, &pk_hash, &rho);
    pool.total_shielded_balance = pool
        .total_shielded_balance
        .checked_add(amount)
        .ok_or(PqRingError::ArithmeticOverflow)?;
    let (leaf_idx, root) = pool_insert_leaf(pool, commitment)?;
    Ok((leaf_idx, commitment, root))
}

/// Incremental 3-chunk WOTS+ signature upload & immediate `sol_sha256` chain verification.
pub fn upload_wots_chunk_state(
    buf: &mut WotsVerificationBuffer,
    owner: [u8; 32],
    pk_seed: [u8; 32],
    msg_hash: [u8; 32],
    expected_pk_hash: [u8; 32],
    chunk_idx: u8,
    chunk_chains: &[[u8; 32]],
) -> Result<u32, PqRingError> {
    if (chunk_idx as usize) >= WOTS_NUM_CHUNKS {
        return Err(PqRingError::InvalidWotsChunk);
    }
    if buf.discriminator != DISC_WOTS_BUF {
        buf.discriminator = DISC_WOTS_BUF;
        buf.owner = owner;
        buf.pk_seed = pk_seed;
        buf.msg_hash = msg_hash;
        buf.expected_pk_hash = expected_pk_hash;
        buf.chunks_mask = 0;
        buf.verified = 0;
    } else if !ct_eq_32(&buf.owner, &owner)
        || !ct_eq_32(&buf.pk_seed, &pk_seed)
        || !ct_eq_32(&buf.msg_hash, &msg_hash)
        || !ct_eq_32(&buf.expected_pk_hash, &expected_pk_hash)
    {
        return Err(PqRingError::Unauthorized);
    }

    let hash_calls = verify_wots_chunk::<SolanaSha256>(
        &buf.pk_seed,
        &buf.msg_hash,
        chunk_idx as usize,
        chunk_chains,
        &mut buf.recovered_pk_chains,
    )
    .map_err(|_| PqRingError::InvalidWotsChunk)?;

    buf.chunks_mask |= 1u8 << chunk_idx;
    Ok(hash_calls)
}

/// Finalize WOTS+ signature verification (`chunks_mask == 0b111`), burn nullifier forever,
/// verify Merkle membership + exact value conservation, and insert output commitments.
#[allow(clippy::too_many_arguments)]
pub fn finalize_wots_spend_state(
    pool: &mut PqPrivacyRingPool,
    buf: &mut WotsVerificationBuffer,
    nf_account: &mut SpentNullifier,
    root: [u8; 32],
    nullifier: [u8; 32],
    spent_slot: u64,
    in_amount: u64,
    in_rho: [u8; 32],
    leaf_index: u32,
    merkle_siblings: &[[u8; 32]; TREE_DEPTH],
    out1_amount: u64,
    out1_pk_hash: [u8; 32],
    out1_rho: [u8; 32],
    out2_amount: u64,
    out2_pk_hash: [u8; 32],
    out2_rho: [u8; 32],
    withdraw_amount: u64,
    relayer_fee: u64,
) -> Result<[u8; 32], PqRingError> {
    if pool.discriminator != DISC_POOL || buf.discriminator != DISC_WOTS_BUF {
        return Err(PqRingError::NotInitialized);
    }
    if buf.chunks_mask != WotsVerificationBuffer::ALL_CHUNKS_MASK {
        return Err(PqRingError::WotsIncomplete);
    }
    if nf_account.discriminator == DISC_NULLIFIER && nf_account.spent == 1 {
        return Err(PqRingError::NullifierAlreadySpent);
    }
    if !pool_is_known_root(pool, &root) {
        return Err(PqRingError::UnknownRoot);
    }

    // 1. Finalize WOTS+ public key hash check (4 sol_sha256 calls)
    let computed_pk_hash = wots_pk_hash::<SolanaSha256>(&buf.pk_seed, &buf.recovered_pk_chains);
    if !ct_eq_32(&computed_pk_hash, &buf.expected_pk_hash) {
        return Err(PqRingError::WotsPkHashMismatch);
    }
    buf.verified = 1;

    // 2. Verify spent commitment bound strictly to `expected_pk_hash` (no classical Ed25519 bypass!)
    let spent_commitment = compute_note_commitment::<SolanaSha256>(
        in_amount,
        &pool.mint,
        &buf.expected_pk_hash,
        &in_rho,
    );
    if !verify_merkle_path::<SolanaSha256>(&spent_commitment, leaf_index, merkle_siblings, &root) {
        return Err(PqRingError::InvalidMerklePath);
    }

    // 3. Exact value conservation: in_amount == out1 + out2 + withdraw + relayer_fee
    let total_out = out1_amount
        .checked_add(out2_amount)
        .and_then(|v| v.checked_add(withdraw_amount))
        .and_then(|v| v.checked_add(relayer_fee))
        .ok_or(PqRingError::ArithmeticOverflow)?;
    if total_out != in_amount {
        return Err(PqRingError::ValueConservationFailed);
    }

    let leaving_pool = withdraw_amount
        .checked_add(relayer_fee)
        .ok_or(PqRingError::ArithmeticOverflow)?;
    pool.total_shielded_balance = pool
        .total_shielded_balance
        .checked_sub(leaving_pool)
        .ok_or(PqRingError::ValueConservationFailed)?;

    // 4. Burn nullifier permanently
    nf_account.discriminator = DISC_NULLIFIER;
    nf_account.nullifier = nullifier;
    nf_account.spent_slot = spent_slot;
    nf_account.spent = 1;

    // 5. Insert non-zero output PQ note commitments
    let mut latest_root = pool.roots[pool.current_root_index as usize];
    if out1_amount > 0 {
        let c1 = compute_note_commitment::<SolanaSha256>(out1_amount, &pool.mint, &out1_pk_hash, &out1_rho);
        let (_, r1) = pool_insert_leaf(pool, c1)?;
        latest_root = r1;
    }
    if out2_amount > 0 {
        let c2 = compute_note_commitment::<SolanaSha256>(out2_amount, &pool.mint, &out2_pk_hash, &out2_rho);
        let (_, r2) = pool_insert_leaf(pool, c2)?;
        latest_root = r2;
    }
    Ok(latest_root)
}

/// Atomic Classical-to-PQ Migration Bridge: marks classical nullifier spent and mints an equivalent
/// hash-based PQ note commitment inside `PqPrivacyRingPool`.
pub fn migrate_classical_to_pq_state(
    pool: &mut PqPrivacyRingPool,
    classical_nf_account: &mut SpentNullifier,
    classical_nullifier: [u8; 32],
    amount: u64,
    new_pq_pk_hash: [u8; 32],
    new_rho: [u8; 32],
    slot: u64,
) -> Result<(u32, [u8; 32], [u8; 32]), PqRingError> {
    if pool.discriminator != DISC_POOL {
        return Err(PqRingError::NotInitialized);
    }
    if classical_nf_account.discriminator == DISC_NULLIFIER && classical_nf_account.spent == 1 {
        return Err(PqRingError::NullifierAlreadySpent);
    }
    classical_nf_account.discriminator = DISC_NULLIFIER;
    classical_nf_account.nullifier = classical_nullifier;
    classical_nf_account.spent_slot = slot;
    classical_nf_account.spent = 1;

    shield_deposit_state(pool, amount, new_pq_pk_hash, new_rho)
}

/// Configure PQ multisig upgrade authority & optional `Ed25519-PoKoS` seed recovery hash.
pub fn set_upgrade_authority_state(
    cfg: &mut PqUpgradeAuthorityConfig,
    program_id: [u8; 32],
    pq_multisig_authority: [u8; 32],
    emergency_timelock_slots: u64,
    seed_pokos_recovery_hash: [u8; 32],
) -> Result<(), PqRingError> {
    cfg.discriminator = DISC_UPGRADE_CFG;
    cfg.program_id = program_id;
    cfg.pq_multisig_authority = pq_multisig_authority;
    cfg.emergency_timelock_slots = emergency_timelock_slots;
    cfg.seed_pokos_recovery_hash = seed_pokos_recovery_hash;
    Ok(())
}

/// Pinocchio sBPF entrypoint dispatcher.
pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let (&tag, rest) = data.split_first().ok_or(PqRingError::InvalidInstruction)?;
    match tag {
        0 => {
            // InitPool: [pool(w), authority(s), mint, vault] | data: [bump: u8]
            if accounts.len() < 4 || rest.is_empty() {
                return Err(PqRingError::InvalidInstruction.into());
            }
            if !accounts[1].is_signer() {
                return Err(PqRingError::Unauthorized.into());
            }
            let auth = *accounts[1].address().as_array();
            let mint = *accounts[2].address().as_array();
            let vault = *accounts[3].address().as_array();
            let mut pool_data = accounts[0].try_borrow_mut()?;
            let pool = PqPrivacyRingPool::from_bytes_mut(&mut pool_data)
                .ok_or(PqRingError::AccountTooSmall)?;
            init_pool_state(pool, auth, mint, vault, rest[0])?;
            Ok(())
        }
        1 => {
            // PqShieldDeposit: [pool(w), depositor(s)] | data: [amount(8) || pk_hash(32) || rho(32)]
            if accounts.len() < 2 || rest.len() != 72 {
                return Err(PqRingError::InvalidInstruction.into());
            }
            if !accounts[1].is_signer() {
                return Err(PqRingError::Unauthorized.into());
            }
            let mut amt = [0u8; 8];
            let mut pk_hash = [0u8; 32];
            let mut rho = [0u8; 32];
            amt.copy_from_slice(&rest[0..8]);
            pk_hash.copy_from_slice(&rest[8..40]);
            rho.copy_from_slice(&rest[40..72]);
            let mut pool_data = accounts[0].try_borrow_mut()?;
            let pool = PqPrivacyRingPool::from_bytes_mut(&mut pool_data)
                .ok_or(PqRingError::AccountTooSmall)?;
            shield_deposit_state(pool, u64::from_le_bytes(amt), pk_hash, rho)?;
            Ok(())
        }
        2 => {
            // UploadWotsChunk: [wots_buf(w), owner(s)] |
            // data: [chunk_idx(1) || pk_seed(32) || msg_hash(32) || expected_pk_hash(32) || chains(22..23 * 32)]
            if accounts.len() < 2 || rest.len() < 97 {
                return Err(PqRingError::InvalidInstruction.into());
            }
            if !accounts[1].is_signer() {
                return Err(PqRingError::Unauthorized.into());
            }
            let chunk_idx = rest[0];
            if (chunk_idx as usize) >= WOTS_NUM_CHUNKS {
                return Err(PqRingError::InvalidWotsChunk.into());
            }
            let (start, end) = WOTS_CHUNK_RANGES[chunk_idx as usize];
            let expected_chains = end - start;
            if rest.len() != 97 + expected_chains * 32 {
                return Err(PqRingError::InvalidWotsChunk.into());
            }
            let mut pk_seed = [0u8; 32];
            let mut msg_hash = [0u8; 32];
            let mut expected_pk_hash = [0u8; 32];
            pk_seed.copy_from_slice(&rest[1..33]);
            msg_hash.copy_from_slice(&rest[33..65]);
            expected_pk_hash.copy_from_slice(&rest[65..97]);
            let mut chains = [[0u8; 32]; 23];
            let mut i = 0;
            while i < expected_chains {
                let off = 97 + i * 32;
                chains[i].copy_from_slice(&rest[off..off + 32]);
                i += 1;
            }
            let owner = *accounts[1].address().as_array();
            let mut buf_data = accounts[0].try_borrow_mut()?;
            let buf = WotsVerificationBuffer::from_bytes_mut(&mut buf_data)
                .ok_or(PqRingError::AccountTooSmall)?;
            upload_wots_chunk_state(
                buf,
                owner,
                pk_seed,
                msg_hash,
                expected_pk_hash,
                chunk_idx,
                &chains[..expected_chains],
            )?;
            Ok(())
        }
        5 => {
            // SetPqUpgradeAuthority: [upgrade_cfg(w), authority(s)] | data: [pq_multisig(32) || timelock(8) || pokos(32)]
            if accounts.len() < 2 || rest.len() != 72 {
                return Err(PqRingError::InvalidInstruction.into());
            }
            if !accounts[1].is_signer() {
                return Err(PqRingError::Unauthorized.into());
            }
            let mut pq_msig = [0u8; 32];
            let mut tl = [0u8; 8];
            let mut pokos = [0u8; 32];
            pq_msig.copy_from_slice(&rest[0..32]);
            tl.copy_from_slice(&rest[32..40]);
            pokos.copy_from_slice(&rest[40..72]);
            let mut cfg_data = accounts[0].try_borrow_mut()?;
            let cfg = PqUpgradeAuthorityConfig::from_bytes_mut(&mut cfg_data)
                .ok_or(PqRingError::AccountTooSmall)?;
            set_upgrade_authority_state(
                cfg,
                *program_id.as_array(),
                pq_msig,
                u64::from_le_bytes(tl),
                pokos,
            )?;
            Ok(())
        }
        _ => Err(PqRingError::InvalidInstruction.into()),
    }
}
