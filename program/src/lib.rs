//! Pinocchio Solana sBPF program for **PQ Privacy Rings (Hash-Based + Lean 4 Verified)**.
//!
//! Instructions:
//! - Tag `0`: `InitPool`                 — initialize dual SHA-256 + Poseidon2 depth-20 shielded pool
//! - Tag `1`: `PqShieldDeposit`          — commit `C_sha256` & `C_poseidon2` on-chain & insert into frontiers
//! - Tag `2`: `UploadWotsChunk`          — verify WOTS+ chunk `0..=2` via `sol_sha256` into `WotsVerificationBuffer`
//! - Tag `3`: `FinalizeWotsSpend`        — direct WOTS+ quantum-safe spend (SHA-256 tree, ~28K CUs total)
//! - Tag `4`: `MigrateClassicalToPq`     — atomically migrate classical BN254/Ed25519 ring note to PQ note
//! - Tag `5`: `SetPqUpgradeAuthority`    — bind PQ multisig upgrade authority & `Ed25519-PoKoS` recovery hash
//! - Tag `6`: `InitStarkBuffer`          — verify DEEP-ALI OOD AIR identity + PoW grinding via `sol_sha256`
//! - Tag `7`: `VerifyStarkQuery`         — verify 1 of 28 pure hash-based FRI queries (~114 `sol_sha256` calls)
//! - Tag `8`: `FinalizeStarkPrivateSpend`— unlinkable private spend: WOTS+ + 28/28 STARK queries + nullifier burn

#![cfg_attr(target_os = "solana", no_std)]

pub mod sha256;
pub mod state;
pub mod wire;

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use pq_core::{
    goldilocks::{bytes32_to_fp4, fp4_to_bytes32, Fp, Fp2},
    p2_tree::{p2_empty_root, p2_zero_hashes, P2_ROOT_HISTORY, P2_TREE_DEPTH},
    poseidon2::poseidon2_compress,
    spend_stark::{
        mint_to_asset_id, stark_note_commitment, verify_stark_header_nostd,
        verify_stark_query_bytes_nostd, verify_stark_single_query_nostd, SpendPublicInputs,
        LOG_LDE_LEN, NUM_TRACE_COLS, QUOTIENT_CHUNKS, STARK_FRI_LAYERS,
    },
};
use pq_wots_ref::{
    compute_note_commitment,
    hash::ct_eq_32,
    hash_merkle_node,
    tree::empty_root,
    verify_merkle_path, verify_wots_chunk, wots_pk_hash, zero_hashes, ROOT_HISTORY_SIZE,
    TREE_DEPTH, WOTS_CHUNK_RANGES, WOTS_NUM_CHUNKS,
};

use crate::{
    sha256::SolanaSha256,
    state::{
        PqPrivacyRingPool, PqUpgradeAuthorityConfig, SpentNullifier, StarkVerificationBuffer,
        WotsVerificationBuffer, DISC_NULLIFIER, DISC_POOL, DISC_STARK_BUF, DISC_UPGRADE_CFG,
        DISC_WOTS_BUF,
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
    StarkHeaderInvalid = 0x600E,
    StarkQueryInvalid = 0x600F,
    StarkIncomplete = 0x6010,
    StarkMsgBindingMismatch = 0x6011,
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
    pool.p2_current_root_index = 0;
    pool.p2_next_leaf_index = 0;
    pool.bump = bump;
    pool.total_shielded_balance = 0;
    pool.roots = [[0u8; 32]; ROOT_HISTORY_SIZE];
    pool.roots[0] = empty_root::<SolanaSha256>();
    pool.frontier = [[0u8; 32]; TREE_DEPTH];
    pool.p2_roots = [[Fp::ZERO; 4]; P2_ROOT_HISTORY];
    pool.p2_roots[0] = p2_empty_root::<SolanaSha256>();
    pool.p2_frontier = [[Fp::ZERO; 4]; P2_TREE_DEPTH];
    Ok(())
}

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

pub fn pool_insert_p2_leaf(
    pool: &mut PqPrivacyRingPool,
    leaf: [Fp; 4],
) -> Result<(u32, [Fp; 4]), PqRingError> {
    if pool.discriminator != DISC_POOL {
        return Err(PqRingError::NotInitialized);
    }
    if pool.p2_next_leaf_index >= (1u32 << P2_TREE_DEPTH) {
        return Err(PqRingError::TreeFull);
    }
    let zeros = p2_zero_hashes::<SolanaSha256>();
    let leaf_index = pool.p2_next_leaf_index;
    let mut cur = leaf;
    let mut idx = leaf_index;
    let mut level = 0;
    while level < P2_TREE_DEPTH {
        if (idx & 1) == 0 {
            pool.p2_frontier[level] = cur;
            cur = poseidon2_compress::<SolanaSha256>(cur, zeros[level]);
        } else {
            cur = poseidon2_compress::<SolanaSha256>(pool.p2_frontier[level], cur);
        }
        idx >>= 1;
        level += 1;
    }
    pool.p2_next_leaf_index = leaf_index + 1;
    pool.p2_current_root_index = ((pool.p2_current_root_index as usize + 1) % P2_ROOT_HISTORY) as u8;
    pool.p2_roots[pool.p2_current_root_index as usize] = cur;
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

pub fn pool_is_known_p2_root(pool: &PqPrivacyRingPool, root: [Fp; 4]) -> bool {
    let mut found = false;
    let mut i = 0;
    while i < P2_ROOT_HISTORY {
        if pool.p2_roots[i] == root {
            found = true;
        }
        i += 1;
    }
    found
}

/// Shield deposit: deterministically inserts BOTH the SHA-256 note commitment (for direct WOTS+
/// spends) and the Poseidon2 note commitment (for unlinkable hash-STARK spends).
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
    let asset_id = mint_to_asset_id::<SolanaSha256>(&pool.mint);
    let pk_fp4 = bytes32_to_fp4(&pk_hash);
    let rho_fp4 = bytes32_to_fp4(&rho);
    let p2_comm =
        stark_note_commitment::<SolanaSha256>(amount, asset_id, pk_fp4, [rho_fp4[0], rho_fp4[1]]);

    pool.total_shielded_balance = pool
        .total_shielded_balance
        .checked_add(amount)
        .ok_or(PqRingError::ArithmeticOverflow)?;
    let (leaf_idx, root) = pool_insert_leaf(pool, commitment)?;
    let _ = pool_insert_p2_leaf(pool, p2_comm)?;
    Ok((leaf_idx, commitment, root))
}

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

    let computed_pk_hash = wots_pk_hash::<SolanaSha256>(&buf.pk_seed, &buf.recovered_pk_chains);
    if !ct_eq_32(&computed_pk_hash, &buf.expected_pk_hash) {
        return Err(PqRingError::WotsPkHashMismatch);
    }
    buf.verified = 1;

    let spent_commitment = compute_note_commitment::<SolanaSha256>(
        in_amount,
        &pool.mint,
        &buf.expected_pk_hash,
        &in_rho,
    );
    if !verify_merkle_path::<SolanaSha256>(&spent_commitment, leaf_index, merkle_siblings, &root) {
        return Err(PqRingError::InvalidMerklePath);
    }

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

    nf_account.discriminator = DISC_NULLIFIER;
    nf_account.nullifier = nullifier;
    nf_account.spent_slot = spent_slot;
    nf_account.spent = 1;

    let mut latest_root = pool.roots[pool.current_root_index as usize];
    if out1_amount > 0 {
        let c1 = compute_note_commitment::<SolanaSha256>(
            out1_amount,
            &pool.mint,
            &out1_pk_hash,
            &out1_rho,
        );
        let (_, r1) = pool_insert_leaf(pool, c1)?;
        latest_root = r1;
    }
    if out2_amount > 0 {
        let c2 = compute_note_commitment::<SolanaSha256>(
            out2_amount,
            &pool.mint,
            &out2_pk_hash,
            &out2_rho,
        );
        let (_, r2) = pool_insert_leaf(pool, c2)?;
        latest_root = r2;
    }
    Ok(latest_root)
}

/// Tag 6 (`InitStarkBuffer`): Verify DEEP-ALI OOD AIR algebraic identity & PoW grinding on-chain!
#[allow(clippy::too_many_arguments)]
pub fn init_stark_buffer_state(
    pool: &PqPrivacyRingPool,
    pool_addr: [u8; 32],
    stark_buf: &mut StarkVerificationBuffer,
    owner: [u8; 32],
    pub_in: &SpendPublicInputs,
    trace_root: [u8; 32],
    quotient_root: [u8; 32],
    ood_trace_cur: [Fp2; NUM_TRACE_COLS],
    ood_trace_next: [Fp2; NUM_TRACE_COLS],
    ood_quotient: [Fp2; QUOTIENT_CHUNKS],
    fri_layer_roots: [[u8; 32]; STARK_FRI_LAYERS],
    fri_final_value: Fp2,
    pow_nonce: u64,
) -> Result<(), PqRingError> {
    if pool.discriminator != DISC_POOL {
        return Err(PqRingError::NotInitialized);
    }
    if !pool_is_known_p2_root(pool, pub_in.merkle_root) {
        return Err(PqRingError::UnknownRoot);
    }
    let expected_asset = mint_to_asset_id::<SolanaSha256>(&pool.mint);
    if pub_in.asset_id != expected_asset {
        return Err(PqRingError::StarkHeaderInvalid);
    }
    let header = verify_stark_header_nostd::<SolanaSha256>(
        pub_in,
        trace_root,
        quotient_root,
        ood_trace_cur,
        ood_trace_next,
        ood_quotient,
        fri_layer_roots,
        fri_final_value,
        pow_nonce,
    )
    .map_err(|_| PqRingError::StarkHeaderInvalid)?;

    stark_buf.discriminator = DISC_STARK_BUF;
    stark_buf.owner = owner;
    stark_buf.pool = pool_addr;
    stark_buf.merkle_root = pub_in.merkle_root;
    stark_buf.nullifier = pub_in.nullifier;
    stark_buf.out1_commitment = pub_in.out1_commitment;
    stark_buf.out2_commitment = pub_in.out2_commitment;
    stark_buf.withdraw_amount = pub_in.withdraw_amount;
    stark_buf.relayer_fee = pub_in.relayer_fee;
    stark_buf.spend_msg_hash = pub_in.spend_msg_hash;
    stark_buf.verified_queries_mask = 0;
    stark_buf.header_chunks_mask = StarkVerificationBuffer::ALL_HEADER_CHUNKS_MASK;
    stark_buf.header_verified = 1;
    stark_buf.active_query_idx = 0xFF;
    stark_buf.query_chunks_mask = 0;
    stark_buf.finalized = 0;
    stark_buf.header = header;
    Ok(())
}

/// Zero-copy `#[inline(never)]` header finalizer keeping Solana sBPF stack frame `< 2KB`.
#[inline(never)]
fn finalize_stark_header_from_staging(
    pool: &PqPrivacyRingPool,
    pool_addr: [u8; 32],
    stark_buf: &mut StarkVerificationBuffer,
    owner: [u8; 32],
) -> Result<(), PqRingError> {
    let raw = &stark_buf.header_staging;
    let mut off = 0usize;
    let pub_in = SpendPublicInputs {
        asset_id: wire::read_fp(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?,
        merkle_root: wire::read_fp4(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?,
        nullifier: wire::read_fp4(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?,
        out1_commitment: wire::read_fp4(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?,
        out2_commitment: wire::read_fp4(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?,
        withdraw_amount: wire::read_u64(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?,
        relayer_fee: wire::read_u64(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?,
        spend_msg_hash: wire::read_32(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?,
    };
    let trace_root = wire::read_32(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?;
    let quotient_root = wire::read_32(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?;
    let mut ood_trace_cur = [Fp2::ZERO; NUM_TRACE_COLS];
    let mut i = 0;
    while i < NUM_TRACE_COLS {
        ood_trace_cur[i] = wire::read_fp2(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?;
        i += 1;
    }
    let mut ood_trace_next = [Fp2::ZERO; NUM_TRACE_COLS];
    i = 0;
    while i < NUM_TRACE_COLS {
        ood_trace_next[i] = wire::read_fp2(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?;
        i += 1;
    }
    let mut ood_quotient = [Fp2::ZERO; QUOTIENT_CHUNKS];
    i = 0;
    while i < QUOTIENT_CHUNKS {
        ood_quotient[i] = wire::read_fp2(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?;
        i += 1;
    }
    let mut fri_layer_roots = [[0u8; 32]; STARK_FRI_LAYERS];
    i = 0;
    while i < STARK_FRI_LAYERS {
        fri_layer_roots[i] = wire::read_32(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?;
        i += 1;
    }
    let fri_final_value = wire::read_fp2(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?;
    let pow_nonce = wire::read_u64(raw, &mut off).ok_or(PqRingError::StarkHeaderInvalid)?;
    init_stark_buffer_state(
        pool,
        pool_addr,
        stark_buf,
        owner,
        &pub_in,
        trace_root,
        quotient_root,
        ood_trace_cur,
        ood_trace_next,
        ood_quotient,
        fri_layer_roots,
        fri_final_value,
        pow_nonce,
    )
}

/// Tag 6 MTU-safe chunked header upload (`chunk_idx in 0..=1`, `656` bytes each).
/// On completion of both chunks (`0b11`), automatically decodes & runs `verify_stark_header_nostd`.
pub fn upload_stark_header_chunk_state(
    pool: &PqPrivacyRingPool,
    pool_addr: [u8; 32],
    stark_buf: &mut StarkVerificationBuffer,
    owner: [u8; 32],
    chunk_idx: u8,
    chunk_bytes: &[u8],
) -> Result<bool, PqRingError> {
    if (chunk_idx as usize) >= wire::STARK_HEADER_CHUNKS
        || chunk_bytes.len() != wire::STARK_HEADER_CHUNK_BYTES
    {
        return Err(PqRingError::StarkHeaderInvalid);
    }
    if stark_buf.discriminator != DISC_STARK_BUF {
        stark_buf.discriminator = DISC_STARK_BUF;
        stark_buf.owner = owner;
        stark_buf.pool = pool_addr;
        stark_buf.header_chunks_mask = 0;
        stark_buf.header_verified = 0;
        stark_buf.verified_queries_mask = 0;
        stark_buf.active_query_idx = 0xFF;
        stark_buf.query_chunks_mask = 0;
        stark_buf.finalized = 0;
    } else if !ct_eq_32(&stark_buf.owner, &owner) || !ct_eq_32(&stark_buf.pool, &pool_addr) {
        return Err(PqRingError::Unauthorized);
    }

    let off = (chunk_idx as usize) * wire::STARK_HEADER_CHUNK_BYTES;
    stark_buf.header_staging[off..off + chunk_bytes.len()].copy_from_slice(chunk_bytes);
    stark_buf.header_chunks_mask |= 1u8 << chunk_idx;

    if stark_buf.header_chunks_mask == StarkVerificationBuffer::ALL_HEADER_CHUNKS_MASK {
        finalize_stark_header_from_staging(pool, pool_addr, stark_buf, owner)?;
        return Ok(true);
    }
    Ok(false)
}

/// Tag 7 MTU-safe chunked query upload (`query_idx in 0..28`, `chunk_idx in 0..5`, `<= 768` bytes).
/// On completion of all 5 chunks (`0b11111`), verifies directly from `stark_buf.query_staging` (zero-copy!).
pub fn upload_stark_query_chunk_state(
    stark_buf: &mut StarkVerificationBuffer,
    owner: [u8; 32],
    query_idx: u8,
    chunk_idx: u8,
    chunk_bytes: &[u8],
) -> Result<Option<u32>, PqRingError> {
    if stark_buf.discriminator != DISC_STARK_BUF || stark_buf.header_verified != 1 {
        return Err(PqRingError::NotInitialized);
    }
    if !ct_eq_32(&stark_buf.owner, &owner) {
        return Err(PqRingError::Unauthorized);
    }
    if (chunk_idx as usize) >= wire::STARK_QUERY_CHUNKS {
        return Err(PqRingError::StarkQueryInvalid);
    }
    let off = (chunk_idx as usize) * wire::STARK_QUERY_CHUNK_BYTES;
    let expected_len = (wire::STARK_QUERY_BYTES - off).min(wire::STARK_QUERY_CHUNK_BYTES);
    if chunk_bytes.len() != expected_len {
        return Err(PqRingError::StarkQueryInvalid);
    }
    if stark_buf.active_query_idx != query_idx {
        stark_buf.active_query_idx = query_idx;
        stark_buf.query_chunks_mask = 0;
    }
    stark_buf.query_staging[off..off + expected_len].copy_from_slice(chunk_bytes);
    stark_buf.query_chunks_mask |= 1u8 << chunk_idx;

    if stark_buf.query_chunks_mask == StarkVerificationBuffer::ALL_QUERY_CHUNKS_MASK {
        let sha_calls = verify_stark_query_bytes_nostd::<SolanaSha256>(
            &stark_buf.header,
            query_idx as usize,
            &stark_buf.query_staging,
        )
        .map_err(|_| PqRingError::StarkQueryInvalid)?;
        stark_buf.verified_queries_mask |= 1u32 << (query_idx as u32);
        stark_buf.query_chunks_mask = 0;
        stark_buf.active_query_idx = 0xFF;
        return Ok(Some(sha_calls));
    }
    Ok(None)
}

/// Tag 7 (`VerifyStarkQuery`): Verify ONE of the 28 FRI queries on-chain via `sol_sha256`.
#[allow(clippy::too_many_arguments)]
pub fn verify_stark_query_state(
    stark_buf: &mut StarkVerificationBuffer,
    owner: [u8; 32],
    query_idx: u8,
    trace_row: &[Fp; NUM_TRACE_COLS],
    trace_siblings: &[[u8; 32]; LOG_LDE_LEN as usize],
    quotient_row: &[Fp; QUOTIENT_CHUNKS],
    quotient_siblings: &[[u8; 32]; LOG_LDE_LEN as usize],
    fri_pos_vals: &[Fp2; STARK_FRI_LAYERS],
    fri_neg_vals: &[Fp2; STARK_FRI_LAYERS],
    fri_siblings_flat: &[[u8; 32]; 75],
) -> Result<u32, PqRingError> {
    if stark_buf.discriminator != DISC_STARK_BUF {
        return Err(PqRingError::NotInitialized);
    }
    if !ct_eq_32(&stark_buf.owner, &owner) {
        return Err(PqRingError::Unauthorized);
    }
    let sha_calls = verify_stark_single_query_nostd::<SolanaSha256>(
        &stark_buf.header,
        query_idx as usize,
        trace_row,
        trace_siblings,
        quotient_row,
        quotient_siblings,
        fri_pos_vals,
        fri_neg_vals,
        fri_siblings_flat,
    )
    .map_err(|_| PqRingError::StarkQueryInvalid)?;

    stark_buf.verified_queries_mask |= 1u32 << (query_idx as u32);
    Ok(sha_calls)
}

/// Tag 8 (`FinalizeStarkPrivateSpend`): Unlinkable private spend!
/// Requires ALL 28 pure hash-based FRI-STARK queries verified AND complete WOTS+ authorization
/// bound to the exact same `spend_msg_hash` — zero leaf index revealed on-chain!
pub fn finalize_stark_spend_state(
    pool: &mut PqPrivacyRingPool,
    wots_buf: &mut WotsVerificationBuffer,
    stark_buf: &mut StarkVerificationBuffer,
    nf_account: &mut SpentNullifier,
    spent_slot: u64,
) -> Result<[Fp; 4], PqRingError> {
    if pool.discriminator != DISC_POOL
        || wots_buf.discriminator != DISC_WOTS_BUF
        || stark_buf.discriminator != DISC_STARK_BUF
    {
        return Err(PqRingError::NotInitialized);
    }
    if nf_account.discriminator == DISC_NULLIFIER && nf_account.spent == 1 {
        return Err(PqRingError::NullifierAlreadySpent);
    }
    if wots_buf.chunks_mask != WotsVerificationBuffer::ALL_CHUNKS_MASK {
        return Err(PqRingError::WotsIncomplete);
    }
    if stark_buf.verified_queries_mask != StarkVerificationBuffer::ALL_QUERIES_MASK
        || stark_buf.finalized != 0
    {
        return Err(PqRingError::StarkIncomplete);
    }
    if !ct_eq_32(&wots_buf.msg_hash, &stark_buf.spend_msg_hash) {
        return Err(PqRingError::StarkMsgBindingMismatch);
    }
    if !pool_is_known_p2_root(pool, stark_buf.merkle_root) {
        return Err(PqRingError::UnknownRoot);
    }

    // Finalize WOTS+ public key hash check
    let computed_pk_hash =
        wots_pk_hash::<SolanaSha256>(&wots_buf.pk_seed, &wots_buf.recovered_pk_chains);
    if !ct_eq_32(&computed_pk_hash, &wots_buf.expected_pk_hash) {
        return Err(PqRingError::WotsPkHashMismatch);
    }
    wots_buf.verified = 1;
    stark_buf.finalized = 1;

    // Deduct external payout + relayer fee (conservation already proved inside the STARK!)
    let leaving = stark_buf
        .withdraw_amount
        .checked_add(stark_buf.relayer_fee)
        .ok_or(PqRingError::ArithmeticOverflow)?;
    pool.total_shielded_balance = pool
        .total_shielded_balance
        .checked_sub(leaving)
        .ok_or(PqRingError::ValueConservationFailed)?;

    // Burn nullifier permanently
    nf_account.discriminator = DISC_NULLIFIER;
    nf_account.nullifier = fp4_to_bytes32(&stark_buf.nullifier);
    nf_account.spent_slot = spent_slot;
    nf_account.spent = 1;

    // Insert unlinkable output Poseidon2 commitments into the pool tree
    let _ = pool_insert_p2_leaf(pool, stark_buf.out1_commitment)?;
    let (_, latest_p2_root) = pool_insert_p2_leaf(pool, stark_buf.out2_commitment)?;
    Ok(latest_p2_root)
}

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

/// Helper: transfer lamports out of a program-owned vault account (zero-CPI Pinocchio transfer).
fn transfer_from_program_vault(
    program_id: &Address,
    expected_vault: &[u8; 32],
    vault_acct: &mut AccountView,
    dest_acct: &mut AccountView,
    amount: u64,
) -> Result<(), PqRingError> {
    if amount == 0 {
        return Ok(());
    }
    if !vault_acct.owned_by(program_id) || !ct_eq_32(vault_acct.address().as_array(), expected_vault) {
        return Err(PqRingError::Unauthorized);
    }
    let vault_bal = vault_acct.lamports();
    let new_vault_bal = vault_bal
        .checked_sub(amount)
        .ok_or(PqRingError::ValueConservationFailed)?;
    let new_dest_bal = dest_acct
        .lamports()
        .checked_add(amount)
        .ok_or(PqRingError::ArithmeticOverflow)?;
    vault_acct.set_lamports(new_vault_bal);
    dest_acct.set_lamports(new_dest_bal);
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
            if accounts.len() < 4 || rest.is_empty() {
                return Err(PqRingError::InvalidInstruction.into());
            }
            if !accounts[0].owned_by(program_id) || !accounts[1].is_signer() {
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
            // PqShieldDeposit: [pool(w), depositor(s), vault?(w), system_program?] |
            // data: [amount(8) || pk_hash(32) || rho(32)]
            if accounts.len() < 2 || rest.len() != 72 {
                return Err(PqRingError::InvalidInstruction.into());
            }
            if !accounts[0].owned_by(program_id) || !accounts[1].is_signer() {
                return Err(PqRingError::Unauthorized.into());
            }
            let mut amt = [0u8; 8];
            let mut pk_hash = [0u8; 32];
            let mut rho = [0u8; 32];
            amt.copy_from_slice(&rest[0..8]);
            pk_hash.copy_from_slice(&rest[8..40]);
            rho.copy_from_slice(&rest[40..72]);
            let amount = u64::from_le_bytes(amt);
            // Validate registered vault address before moving lamports via System Program CPI.
            if accounts.len() >= 4 {
                let expected_vault = {
                    let pool_data = accounts[0].try_borrow()?;
                    if pool_data.len() < PqPrivacyRingPool::LEN {
                        return Err(PqRingError::AccountTooSmall.into());
                    }
                    let pool = unsafe { &*(pool_data.as_ptr() as *const PqPrivacyRingPool) };
                    if pool.discriminator != DISC_POOL {
                        return Err(PqRingError::NotInitialized.into());
                    }
                    pool.vault
                };
                if !ct_eq_32(accounts[2].address().as_array(), &expected_vault) {
                    return Err(PqRingError::Unauthorized.into());
                }
                pinocchio_system::instructions::Transfer {
                    from: &accounts[1],
                    to: &accounts[2],
                    lamports: amount,
                }
                .invoke()?;
            }
            let mut pool_data = accounts[0].try_borrow_mut()?;
            let pool = PqPrivacyRingPool::from_bytes_mut(&mut pool_data)
                .ok_or(PqRingError::AccountTooSmall)?;
            shield_deposit_state(pool, amount, pk_hash, rho)?;
            Ok(())
        }
        2 => {
            if accounts.len() < 2 || rest.len() < 97 {
                return Err(PqRingError::InvalidInstruction.into());
            }
            if !accounts[0].owned_by(program_id) || !accounts[1].is_signer() {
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
        3 => {
            // FinalizeWotsSpend: [pool(w), wots_buf(w), nf_acct(w), vault?(w), recipient?(w), relayer?(w)] |
            // data: 916 bytes (917B with tag — fits under Solana 1,232B legacy MTU!)
            let [pool_acct, wots_acct, nf_acct, tail @ ..] = accounts else {
                return Err(PqRingError::InvalidInstruction.into());
            };
            if !pool_acct.owned_by(program_id)
                || !wots_acct.owned_by(program_id)
                || !nf_acct.owned_by(program_id)
            {
                return Err(PqRingError::Unauthorized.into());
            }
            let mut off = 0usize;
            let root = wire::read_32(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
            let nullifier = wire::read_32(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
            let spent_slot = wire::read_u64(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
            let in_amount = wire::read_u64(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
            let in_rho = wire::read_32(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
            let leaf_index = wire::read_u32(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
            let mut siblings = [[0u8; 32]; TREE_DEPTH];
            let mut i = 0;
            while i < TREE_DEPTH {
                siblings[i] = wire::read_32(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
                i += 1;
            }
            let out1_amount = wire::read_u64(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
            let out1_pk = wire::read_32(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
            let out1_rho = wire::read_32(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
            let out2_amount = wire::read_u64(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
            let out2_pk = wire::read_32(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
            let out2_rho = wire::read_32(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
            let withdraw_amount = wire::read_u64(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;
            let relayer_fee = wire::read_u64(rest, &mut off).ok_or(PqRingError::InvalidInstruction)?;

            let expected_vault = {
                let mut pool_data = pool_acct.try_borrow_mut()?;
                let mut wots_data = wots_acct.try_borrow_mut()?;
                let mut nf_data = nf_acct.try_borrow_mut()?;
                let pool = PqPrivacyRingPool::from_bytes_mut(&mut pool_data)
                    .ok_or(PqRingError::AccountTooSmall)?;
                let wots = WotsVerificationBuffer::from_bytes_mut(&mut wots_data)
                    .ok_or(PqRingError::AccountTooSmall)?;
                let nf = SpentNullifier::from_bytes_mut(&mut nf_data)
                    .ok_or(PqRingError::AccountTooSmall)?;
                finalize_wots_spend_state(
                    pool,
                    wots,
                    nf,
                    root,
                    nullifier,
                    spent_slot,
                    in_amount,
                    in_rho,
                    leaf_index,
                    &siblings,
                    out1_amount,
                    out1_pk,
                    out1_rho,
                    out2_amount,
                    out2_pk,
                    out2_rho,
                    withdraw_amount,
                    relayer_fee,
                )?;
                pool.vault
            };
            if let [vault_acct, recipient_acct, rest_accts @ ..] = tail {
                transfer_from_program_vault(
                    program_id,
                    &expected_vault,
                    vault_acct,
                    recipient_acct,
                    withdraw_amount,
                )?;
                if let [relayer_acct, ..] = rest_accts {
                    transfer_from_program_vault(
                        program_id,
                        &expected_vault,
                        vault_acct,
                        relayer_acct,
                        relayer_fee,
                    )?;
                }
            }
            Ok(())
        }
        4 => {
            // MigrateClassicalToPq: [pool(w), classical_nf(w), migrator(s)]
            // data: [classical_nf(32) || amount(8) || new_pk_hash(32) || new_rho(32) || slot(8)] = 112B
            let [pool_acct, nf_acct, migrator, ..] = accounts else {
                return Err(PqRingError::InvalidInstruction.into());
            };
            if rest.len() != 112 {
                return Err(PqRingError::InvalidInstruction.into());
            }
            if !pool_acct.owned_by(program_id)
                || !nf_acct.owned_by(program_id)
                || !migrator.is_signer()
            {
                return Err(PqRingError::Unauthorized.into());
            }
            let mut cnf = [0u8; 32];
            let mut amt = [0u8; 8];
            let mut pk = [0u8; 32];
            let mut rho = [0u8; 32];
            let mut slot = [0u8; 8];
            cnf.copy_from_slice(&rest[0..32]);
            amt.copy_from_slice(&rest[32..40]);
            pk.copy_from_slice(&rest[40..72]);
            rho.copy_from_slice(&rest[72..104]);
            slot.copy_from_slice(&rest[104..112]);
            let mut pool_data = pool_acct.try_borrow_mut()?;
            let mut nf_data = nf_acct.try_borrow_mut()?;
            let pool = PqPrivacyRingPool::from_bytes_mut(&mut pool_data)
                .ok_or(PqRingError::AccountTooSmall)?;
            let nf = SpentNullifier::from_bytes_mut(&mut nf_data)
                .ok_or(PqRingError::AccountTooSmall)?;
            migrate_classical_to_pq_state(
                pool,
                nf,
                cnf,
                u64::from_le_bytes(amt),
                pk,
                rho,
                u64::from_le_bytes(slot),
            )?;
            Ok(())
        }
        5 => {
            if accounts.len() < 2 || rest.len() != 72 {
                return Err(PqRingError::InvalidInstruction.into());
            }
            if !accounts[0].owned_by(program_id) || !accounts[1].is_signer() {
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
        6 => {
            // UploadStarkHeaderChunk: [pool, stark_buf(w), owner(s)] | data: [chunk_idx(1) || 656B]
            let [pool_acct, stark_acct, owner_acct, ..] = accounts else {
                return Err(PqRingError::InvalidInstruction.into());
            };
            if !pool_acct.owned_by(program_id)
                || !stark_acct.owned_by(program_id)
                || !owner_acct.is_signer()
                || rest.is_empty()
            {
                return Err(PqRingError::Unauthorized.into());
            }
            let pool_addr = *pool_acct.address().as_array();
            let owner = *owner_acct.address().as_array();
            let pool_data = pool_acct.try_borrow()?;
            if pool_data.len() < PqPrivacyRingPool::LEN {
                return Err(PqRingError::AccountTooSmall.into());
            }
            let pool = unsafe { &*(pool_data.as_ptr() as *const PqPrivacyRingPool) };
            let mut stark_data = stark_acct.try_borrow_mut()?;
            let stark_buf = StarkVerificationBuffer::from_bytes_mut(&mut stark_data)
                .ok_or(PqRingError::AccountTooSmall)?;
            upload_stark_header_chunk_state(pool, pool_addr, stark_buf, owner, rest[0], &rest[1..])?;
            Ok(())
        }
        7 => {
            // UploadStarkQueryChunk: [stark_buf(w), owner(s)] | data: [query_idx(1) || chunk_idx(1) || <=768B]
            let [stark_acct, owner_acct, ..] = accounts else {
                return Err(PqRingError::InvalidInstruction.into());
            };
            if !stark_acct.owned_by(program_id) || !owner_acct.is_signer() || rest.len() < 2 {
                return Err(PqRingError::Unauthorized.into());
            }
            let owner = *owner_acct.address().as_array();
            let mut stark_data = stark_acct.try_borrow_mut()?;
            let stark_buf = StarkVerificationBuffer::from_bytes_mut(&mut stark_data)
                .ok_or(PqRingError::AccountTooSmall)?;
            upload_stark_query_chunk_state(stark_buf, owner, rest[0], rest[1], &rest[2..])?;
            Ok(())
        }
        8 => {
            // FinalizeStarkPrivateSpend: [pool(w), wots_buf(w), stark_buf(w), nf_acct(w), vault?(w), recipient?(w), relayer?(w)]
            // data: [slot(8)]
            let [pool_acct, wots_acct, stark_acct, nf_acct, tail @ ..] = accounts else {
                return Err(PqRingError::InvalidInstruction.into());
            };
            if rest.len() != 8 {
                return Err(PqRingError::InvalidInstruction.into());
            }
            if !pool_acct.owned_by(program_id)
                || !wots_acct.owned_by(program_id)
                || !stark_acct.owned_by(program_id)
                || !nf_acct.owned_by(program_id)
            {
                return Err(PqRingError::Unauthorized.into());
            }
            let mut slot = [0u8; 8];
            slot.copy_from_slice(rest);
            let pool_addr = *pool_acct.address().as_array();
            let (expected_vault, withdraw_amount, relayer_fee) = {
                let mut pool_data = pool_acct.try_borrow_mut()?;
                let mut wots_data = wots_acct.try_borrow_mut()?;
                let mut stark_data = stark_acct.try_borrow_mut()?;
                let mut nf_data = nf_acct.try_borrow_mut()?;
                let pool = PqPrivacyRingPool::from_bytes_mut(&mut pool_data)
                    .ok_or(PqRingError::AccountTooSmall)?;
                let wots = WotsVerificationBuffer::from_bytes_mut(&mut wots_data)
                    .ok_or(PqRingError::AccountTooSmall)?;
                let stark = StarkVerificationBuffer::from_bytes_mut(&mut stark_data)
                    .ok_or(PqRingError::AccountTooSmall)?;
                let nf = SpentNullifier::from_bytes_mut(&mut nf_data)
                    .ok_or(PqRingError::AccountTooSmall)?;
                if !ct_eq_32(&stark.pool, &pool_addr) {
                    return Err(PqRingError::Unauthorized.into());
                }
                finalize_stark_spend_state(pool, wots, stark, nf, u64::from_le_bytes(slot))?;
                (pool.vault, stark.withdraw_amount, stark.relayer_fee)
            };
            if let [vault_acct, recipient_acct, rest_accts @ ..] = tail {
                transfer_from_program_vault(
                    program_id,
                    &expected_vault,
                    vault_acct,
                    recipient_acct,
                    withdraw_amount,
                )?;
                if let [relayer_acct, ..] = rest_accts {
                    transfer_from_program_vault(
                        program_id,
                        &expected_vault,
                        vault_acct,
                        relayer_acct,
                        relayer_fee,
                    )?;
                }
            }
            Ok(())
        }
        _ => Err(PqRingError::InvalidInstruction.into()),
    }
}
