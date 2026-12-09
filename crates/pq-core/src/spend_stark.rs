//! Pure Hash-Based **DEEP-ALI FRI-STARK** for End-to-End Unlinkable PQ Shielded Spends.
//!
//! Zero elliptic curves, zero lattices, zero BN254 pairings, zero trusted setup.
//!
//! Trace layout (`TRACE_LEN = 1024 = 32 blocks * 32 rows`, `NUM_TRACE_COLS = 19`):
//! - **Blocks  0.. 1** (rows   0.. 63): Nullifier `public_nf = Poseidon2(STARK_DOM_NF, [sk_seed[0..4], leaf_index])`
//! - **Blocks  2.. 3** (rows  64..127): Input Note `C_in = Poseidon2(STARK_DOM_NOTE, [in_amt, asset_id, in_pk[0..4], in_rho[0..2]])`
//! - **Blocks  4..23** (rows 128..767): Depth-20 Poseidon2 Merkle Path from `C_in` -> `public_merkle_root`,
//!                                      accumulating hidden `leaf_index = sum(b_l * 2^l)`
//! - **Blocks 24..25** (rows 768..831): Output Note 1 `public_out1 = Poseidon2(STARK_DOM_NOTE, [out1_amt, asset_id, ...])`
//! - **Blocks 26..27** (rows 832..895): Output Note 2 `public_out2 = Poseidon2(STARK_DOM_NOTE, [out2_amt, asset_id, ...])`
//! - **Rows 896..944** (48 steps):      Binary 48-bit range proofs on `in_amt`, `out1_amt`, `out2_amt` +
//!                                      exact value conservation `in_amt == out1_amt + out2_amt + withdraw + fee`.

use pq_wots_ref::Sha256Backend;

#[cfg(feature = "std")]
use crate::fri::{fri_prove, fri_verify, hash_fri_node, FriProof};
use crate::fri::{
    verify_fri_merkle_path, FriError, Sha256Transcript, FRI_BLOWUP, FRI_COSET_SHIFT,
    FRI_NUM_QUERIES,
};
use crate::goldilocks::{bytes32_to_fp4, Fp, Fp2};
#[cfg(feature = "std")]
use crate::goldilocks::{evaluate_coset_lde, intt_in_place};
#[cfg(feature = "std")]
use crate::p2_tree::p2_verify_merkle_path;
use crate::p2_tree::P2_TREE_DEPTH;
#[cfg(feature = "std")]
use crate::poseidon2::{external_linear_layer, internal_linear_layer};
use crate::poseidon2::{
    poseidon2_hash, round_constant, INTERNAL_DIAG_M1, POSEIDON2_FULL_ROUNDS_HALF,
    POSEIDON2_PARTIAL_ROUNDS, POSEIDON2_TOTAL_ROUNDS, POSEIDON2_WIDTH,
};

pub const TRACE_LEN: usize = 1024;
pub const LOG_TRACE_LEN: u32 = 10;
pub const BLOCK_LEN: usize = 32;
pub const NUM_BLOCKS: usize = TRACE_LEN / BLOCK_LEN; // 32
pub const LDE_LEN: usize = TRACE_LEN * FRI_BLOWUP; // 8192
pub const LOG_LDE_LEN: u32 = LOG_TRACE_LEN + 3; // 13
pub const RANGE_BITS: usize = 48;
pub const RANGE_START_ROW: usize = 896;
pub const NUM_TRACE_COLS: usize = 19;
pub const QUOTIENT_CHUNKS: usize = 7;
pub const STARK_POW_BITS: u32 = 12;

/// Domain tags for compact 8-element Poseidon2 note commitments & 5-element nullifiers.
pub const STARK_DOM_NOTE: u64 = 0x5051_5354_4E4F_0001;
pub const STARK_DOM_NF: u64 = 0x5051_5354_4E46_0001;

// Trace column indices
const COL_BIT_A: usize = 8; // Merkle direction bit (blocks 4..23) & in_amt range bit
const COL_BIT_B: usize = 9; // out1_amt range bit
const COL_BIT_C: usize = 10; // out2_amt range bit
const COL_CARRY_IDX: usize = 11; // constant hidden leaf_index
const COL_ACC_IDX: usize = 12; // accumulated sum b_l * 2^l
const COL_CARRY_IN: usize = 13; // constant hidden in_amount
const COL_CARRY_OUT1: usize = 14; // constant hidden out1_amount
const COL_CARRY_OUT2: usize = 15; // constant hidden out2_amount
const COL_ACC_IN: usize = 16; // 48-bit range accumulator for in_amount
const COL_ACC_OUT1: usize = 17; // 48-bit range accumulator for out1_amount
const COL_ACC_OUT2: usize = 18; // 48-bit range accumulator for out2_amount

/// Compact 8-element Poseidon2 note commitment (`2` permutations).
pub fn stark_note_commitment<H: Sha256Backend>(
    amount: u64,
    asset_id: Fp,
    pk_hash: [Fp; 4],
    rho: [Fp; 2],
) -> [Fp; 4] {
    let inputs = [
        Fp::new(amount),
        asset_id,
        pk_hash[0],
        pk_hash[1],
        pk_hash[2],
        pk_hash[3],
        rho[0],
        rho[1],
    ];
    poseidon2_hash::<H>(STARK_DOM_NOTE, &inputs)
}

/// Compact 5-element Poseidon2 nullifier (`2` permutations).
pub fn stark_nullifier<H: Sha256Backend>(sk_seed: [Fp; 4], leaf_index: u32) -> [Fp; 4] {
    let inputs = [
        sk_seed[0],
        sk_seed[1],
        sk_seed[2],
        sk_seed[3],
        Fp::new(leaf_index as u64),
    ];
    poseidon2_hash::<H>(STARK_DOM_NF, &inputs)
}

pub fn mint_to_asset_id<H: Sha256Backend>(mint: &[u8; 32]) -> Fp {
    let m = bytes32_to_fp4(mint);
    poseidon2_hash::<H>(0x5051_4D49_4E54_0001, &m)[0]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendPublicInputs {
    pub asset_id: Fp,
    pub merkle_root: [Fp; 4],
    pub nullifier: [Fp; 4],
    pub out1_commitment: [Fp; 4],
    pub out2_commitment: [Fp; 4],
    pub withdraw_amount: u64,
    pub relayer_fee: u64,
    pub spend_msg_hash: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct SpendWitness {
    pub sk_seed: [Fp; 4],
    pub in_pk_hash: [Fp; 4],
    pub in_rho: [Fp; 2],
    pub in_amount: u64,
    pub leaf_index: u32,
    pub merkle_siblings: [[Fp; 4]; P2_TREE_DEPTH],
    pub out1_amount: u64,
    pub out1_pk_hash: [Fp; 4],
    pub out1_rho: [Fp; 2],
    pub out2_amount: u64,
    pub out2_pk_hash: [Fp; 4],
    pub out2_rho: [Fp; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StarkError {
    InvalidWitness,
    InvalidProofStructure,
    InvalidTraceMerklePath,
    InvalidQuotientMerklePath,
    OodConstraintMismatch,
    DeepConsistencyMismatch,
    FriFailed(FriError),
}

#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub struct SpendStarkProof {
    pub trace_root: [u8; 32],
    pub quotient_root: [u8; 32],
    pub ood_trace_cur: [Fp2; NUM_TRACE_COLS],
    pub ood_trace_next: [Fp2; NUM_TRACE_COLS],
    pub ood_quotient: [Fp2; QUOTIENT_CHUNKS],
    /// Query openings at each FRI query's initial position `pos` (opening trace & quotient rows).
    pub trace_openings: Vec<([Fp; NUM_TRACE_COLS], Vec<[u8; 32]>)>,
    pub quotient_openings: Vec<([Fp; QUOTIENT_CHUNKS], Vec<[u8; 32]>)>,
    pub fri: FriProof,
}

pub fn absorb_public_inputs<H: Sha256Backend>(
    ts: &mut Sha256Transcript,
    pub_in: &SpendPublicInputs,
) {
    ts.absorb_bytes::<H>(b"ASSET", &pub_in.asset_id.to_le_bytes());
    for (i, &f) in pub_in.merkle_root.iter().enumerate() {
        ts.absorb_bytes::<H>(&[b'M', i as u8], &f.to_le_bytes());
    }
    for (i, &f) in pub_in.nullifier.iter().enumerate() {
        ts.absorb_bytes::<H>(&[b'N', i as u8], &f.to_le_bytes());
    }
    for (i, &f) in pub_in.out1_commitment.iter().enumerate() {
        ts.absorb_bytes::<H>(&[b'1', i as u8], &f.to_le_bytes());
    }
    for (i, &f) in pub_in.out2_commitment.iter().enumerate() {
        ts.absorb_bytes::<H>(&[b'2', i as u8], &f.to_le_bytes());
    }
    ts.absorb_bytes::<H>(b"WAMT", &pub_in.withdraw_amount.to_le_bytes());
    ts.absorb_bytes::<H>(b"RFEE", &pub_in.relayer_fee.to_le_bytes());
    ts.absorb_bytes::<H>(b"SMSG", &pub_in.spend_msg_hash);
}

#[inline]
fn hash_row_fp<H: Sha256Backend, const W: usize>(domain: &[u8], row: &[Fp; W]) -> [u8; 32] {
    let mut bytes = [0u8; 19 * 8];
    let mut i = 0;
    while i < W {
        bytes[i * 8..(i + 1) * 8].copy_from_slice(&row[i].to_le_bytes());
        i += 1;
    }
    H::hashv(&[domain, &bytes[..W * 8]])
}

#[inline]
fn apply_mat4_fp2(x: &mut [Fp2; 4]) {
    let t0 = x[0].add(x[1]);
    let t1 = x[2].add(x[3]);
    let t2 = x[1].add(x[1]).add(t1);
    let t3 = x[3].add(x[3]).add(t0);
    let t4 = t1.add(t1).add(t1).add(t1).add(t3);
    let t5 = t0.add(t0).add(t0).add(t0).add(t2);
    let t6 = t3.add(t5);
    let t7 = t2.add(t4);
    x[0] = t6;
    x[1] = t5;
    x[2] = t7;
    x[3] = t4;
}

#[inline]
fn ext_linear_fp2(state: &mut [Fp2; POSEIDON2_WIDTH]) {
    let mut a = [state[0], state[1], state[2], state[3]];
    let mut b = [state[4], state[5], state[6], state[7]];
    apply_mat4_fp2(&mut a);
    apply_mat4_fp2(&mut b);
    for i in 0..4 {
        let s = a[i].add(b[i]);
        state[i] = a[i].add(s);
        state[i + 4] = b[i].add(s);
    }
}

#[inline]
fn int_linear_fp2(state: &mut [Fp2; POSEIDON2_WIDTH]) {
    let mut sum = Fp2::ZERO;
    for s in state.iter() {
        sum = sum.add(*s);
    }
    for i in 0..POSEIDON2_WIDTH {
        state[i] = sum.add(state[i].mul_base(Fp::new(INTERNAL_DIAG_M1[i])));
    }
}

#[inline]
fn pow7_fp2(x: Fp2) -> Fp2 {
    let x2 = x.mul(x);
    let x3 = x2.mul(x);
    let x4 = x2.mul(x2);
    x4.mul(x3)
}

const OMEGA_5: Fp = Fp::two_adic_root(5);
const OMEGA_10: Fp = Fp::two_adic_root(LOG_TRACE_LEN);
const INV_32: Fp = match Fp::new(32).inv() {
    Some(v) => v,
    None => Fp::ZERO,
};
const INV_1024: Fp = match Fp::new(TRACE_LEN as u64).inv() {
    Some(v) => v,
    None => Fp::ZERO,
};

/// Montgomery batch inversion in `Fp2` using 1 field inversion instead of `N`.
#[inline(never)]
fn batch_inv_fp2<const N: usize>(vals: &mut [Fp2; N]) {
    let mut prefix = [Fp2::ONE; N];
    let mut acc = Fp2::ONE;
    let mut i = 0;
    while i < N {
        prefix[i] = acc;
        acc = acc.mul(vals[i]);
        i += 1;
    }
    let mut inv_acc = acc.inv().unwrap();
    i = N;
    while i > 0 {
        i -= 1;
        let orig = vals[i];
        vals[i] = prefix[i].mul(inv_acc);
        inv_acc = inv_acc.mul(orig);
    }
}

/// Evaluate ALL 12 32-periodic Poseidon2 selectors & round-constant polynomials at `z_pow_32`
/// using a SINGLE Montgomery batch inversion (1 `Fp2::inv` instead of ~240!).
#[inline(never)]
fn eval_poseidon2_periodic<H: Sha256Backend>(
    z_pow_32: Fp2,
) -> (Fp2, Fp2, Fp2, Fp2, [Fp2; POSEIDON2_WIDTH]) {
    let mut y32 = z_pow_32;
    let mut k = 0;
    while k < 5 {
        y32 = y32.mul(y32);
        k += 1;
    }
    let num = y32.sub(Fp2::ONE);

    let mut basis = [Fp2::ZERO; 32];
    if num == Fp2::ZERO {
        let mut wk = Fp::ONE;
        let mut i = 0;
        while i < 32 {
            if z_pow_32 == Fp2::from_base(wk) {
                basis[i] = Fp2::ONE;
                break;
            }
            wk = wk.mul(OMEGA_5);
            i += 1;
        }
    } else {
        let mut denoms = [Fp2::ONE; 32];
        let mut wk = Fp::ONE;
        let mut i = 0;
        while i < 32 {
            denoms[i] = z_pow_32.sub(Fp2::from_base(wk));
            wk = wk.mul(OMEGA_5);
            i += 1;
        }
        batch_inv_fp2(&mut denoms);
        let scale = num.mul_base(INV_32);
        wk = Fp::ONE;
        i = 0;
        while i < 32 {
            basis[i] = scale.mul_base(wk).mul(denoms[i]);
            wk = wk.mul(OMEGA_5);
            i += 1;
        }
    }

    let is_init = basis[0];
    let not_block_end = Fp2::ONE.sub(basis[31]);
    let mut is_full = Fp2::ZERO;
    let mut r = 1usize;
    while r <= POSEIDON2_FULL_ROUNDS_HALF {
        is_full = is_full.add(basis[r]);
        r += 1;
    }
    let mut is_part = Fp2::ZERO;
    while r <= POSEIDON2_FULL_ROUNDS_HALF + POSEIDON2_PARTIAL_ROUNDS {
        is_part = is_part.add(basis[r]);
        r += 1;
    }
    while r <= POSEIDON2_TOTAL_ROUNDS {
        is_full = is_full.add(basis[r]);
        r += 1;
    }

    let mut rc_eval = [Fp2::ZERO; POSEIDON2_WIDTH];
    let mut round = 0usize;
    while round < POSEIDON2_TOTAL_ROUNDS {
        let b = basis[round + 1];
        if round < POSEIDON2_FULL_ROUNDS_HALF
            || round >= POSEIDON2_FULL_ROUNDS_HALF + POSEIDON2_PARTIAL_ROUNDS
        {
            let mut c = 0usize;
            while c < POSEIDON2_WIDTH {
                rc_eval[c] = rc_eval[c].add(b.mul_base(round_constant::<H>(round as u8, c as u8)));
                c += 1;
            }
        } else {
            rc_eval[0] = rc_eval[0].add(b.mul_base(round_constant::<H>(round as u8, 0)));
        }
        round += 1;
    }
    (is_init, is_full, is_part, not_block_end, rc_eval)
}

/// Batch-evaluate `N` Lagrange selectors `L_{rows[i]}(z)` using 1 single `Fp2::inv`.
#[inline(never)]
fn eval_lagrange_batch<const N: usize>(z: Fp2, z_h: Fp2, rows: &[usize; N]) -> [Fp2; N] {
    let mut w_rs = [Fp::ZERO; N];
    let mut denoms = [Fp2::ONE; N];
    let mut i = 0;
    while i < N {
        let wr = OMEGA_10.pow(rows[i] as u64);
        w_rs[i] = wr;
        denoms[i] = z.sub(Fp2::from_base(wr));
        i += 1;
    }
    batch_inv_fp2(&mut denoms);
    let scale = z_h.mul_base(INV_1024);
    let mut out = [Fp2::ZERO; N];
    i = 0;
    while i < N {
        out[i] = scale.mul_base(w_rs[i]).mul(denoms[i]);
        i += 1;
    }
    out
}

/// Evaluate `sum_{step=0..48} L_{896+step}(z)` using 1 single `Fp2::inv` and sequential `omega` steps.
#[inline(never)]
fn eval_range_selector_sum(z: Fp2, z_h: Fp2) -> Fp2 {
    let mut w_rs = [Fp::ZERO; RANGE_BITS];
    let mut denoms = [Fp2::ONE; RANGE_BITS];
    let mut wr = OMEGA_10.pow(RANGE_START_ROW as u64);
    let mut i = 0;
    while i < RANGE_BITS {
        w_rs[i] = wr;
        denoms[i] = z.sub(Fp2::from_base(wr));
        wr = wr.mul(OMEGA_10);
        i += 1;
    }
    batch_inv_fp2(&mut denoms);
    let scale = z_h.mul_base(INV_1024);
    let mut sum = Fp2::ZERO;
    i = 0;
    while i < RANGE_BITS {
        sum = sum.add(denoms[i].mul_base(w_rs[i]));
        i += 1;
    }
    sum.mul(scale)
}

/// Evaluate ALL AIR constraints combined with `alpha` at `z in Fp2`.
/// Shared verbatim between prover (on LDE points) and verifier (at OOD point `z`).
pub fn eval_air_constraints_fp2<H: Sha256Backend>(
    z: Fp2,
    cur: &[Fp2; NUM_TRACE_COLS],
    next: &[Fp2; NUM_TRACE_COLS],
    pub_in: &SpendPublicInputs,
    alpha: Fp2,
) -> Fp2 {
    let mut z32 = z;
    for _ in 0..5 {
        z32 = z32.mul(z32);
    }
    let mut z1024 = z32;
    for _ in 0..5 {
        z1024 = z1024.mul(z1024);
    }
    let z_h = z1024.sub(Fp2::ONE);

    let (is_init, is_full, is_part, not_block_end, rc) = eval_poseidon2_periodic::<H>(z32);

    let mut acc = Fp2::ZERO;
    let mut a_pow = Fp2::ONE;
    let mut push = |val: Fp2| {
        acc = acc.add(a_pow.mul(val));
        a_pow = a_pow.mul(alpha);
    };

    // --- A. Uniform Poseidon2 round transitions across all 32 blocks ---
    let mut st_init = [
        cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], cur[7],
    ];
    ext_linear_fp2(&mut st_init);
    for c in 0..POSEIDON2_WIDTH {
        push(is_init.mul(next[c].sub(st_init[c])));
    }

    let mut st_full = [Fp2::ZERO; POSEIDON2_WIDTH];
    for c in 0..POSEIDON2_WIDTH {
        st_full[c] = pow7_fp2(cur[c].add(rc[c]));
    }
    ext_linear_fp2(&mut st_full);
    for c in 0..POSEIDON2_WIDTH {
        push(is_full.mul(next[c].sub(st_full[c])));
    }

    let mut st_part = [
        pow7_fp2(cur[0].add(rc[0])),
        cur[1],
        cur[2],
        cur[3],
        cur[4],
        cur[5],
        cur[6],
        cur[7],
    ];
    int_linear_fp2(&mut st_part);
    for c in 0..POSEIDON2_WIDTH {
        push(is_part.mul(next[c].sub(st_part[c])));
    }

    // --- B. Boolean constraints on bit columns everywhere ---
    for bcol in [COL_BIT_A, COL_BIT_B, COL_BIT_C] {
        push(cur[bcol].mul(cur[bcol].sub(Fp2::ONE)));
    }

    // --- C. Constant-carry columns on rows 0..1022 ---
    let not_last = z.sub(Fp2::from_base(OMEGA_10.pow((TRACE_LEN - 1) as u64)));
    for ccol in [COL_CARRY_IDX, COL_CARRY_IN, COL_CARRY_OUT1, COL_CARRY_OUT2] {
        push(not_last.mul(next[ccol].sub(cur[ccol])));
    }
    // `COL_ACC_IDX` stays constant within each 32-row block (updates only at Merkle block boundaries)
    push(not_block_end.mul(next[COL_ACC_IDX].sub(cur[COL_ACC_IDX])));

    // Batch-invert all 15 fixed boundary rows (1 Fp2::inv) and 20 Merkle link rows (1 Fp2::inv)
    const FIXED_ROWS: [usize; 15] = [
        0, 31, 63, 64, 95, 127, 767, 768, 799, 831, 832, 863, 895, RANGE_START_ROW,
        RANGE_START_ROW + RANGE_BITS,
    ];
    let fl = eval_lagrange_batch(z, z_h, &FIXED_ROWS);
    let (l0, l31, l63, l64, l95, l127, l767, l768, l799, l831, l832, l863, l895, l896, l944) = (
        fl[0], fl[1], fl[2], fl[3], fl[4], fl[5], fl[6], fl[7], fl[8], fl[9], fl[10], fl[11],
        fl[12], fl[13], fl[14],
    );

    // --- D. Exact Value Conservation at row 0 ---
    let pub_out = Fp2::from_base(Fp::new(pub_in.withdraw_amount).add(Fp::new(pub_in.relayer_fee)));
    push(l0.mul(cur[COL_CARRY_IN].sub(cur[COL_CARRY_OUT1]).sub(cur[COL_CARRY_OUT2]).sub(pub_out)));

    // --- E. Blocks 0..1: Nullifier Sponge `Poseidon2(STARK_DOM_NF, [sk_seed[0..4], leaf_index])` ---
    push(l0.mul(cur[4].sub(Fp2::from_base(Fp::new(STARK_DOM_NF)))));
    push(l0.mul(cur[5].sub(Fp2::from_base(Fp::new(5)))));
    push(l0.mul(cur[6]));
    push(l0.mul(cur[7]));

    push(l31.mul(next[0].sub(cur[0]).sub(cur[COL_CARRY_IDX])));
    for c in 1..8 {
        push(l31.mul(next[c].sub(cur[c])));
    }

    for c in 0..4 {
        push(l63.mul(cur[c].sub(Fp2::from_base(pub_in.nullifier[c]))));
    }

    // --- F. Blocks 2..3: Input Note Commitment `C_in` ---
    push(l64.mul(cur[0].sub(cur[COL_CARRY_IN])));
    push(l64.mul(cur[1].sub(Fp2::from_base(pub_in.asset_id))));
    push(l64.mul(cur[4].sub(Fp2::from_base(Fp::new(STARK_DOM_NOTE)))));
    push(l64.mul(cur[5].sub(Fp2::from_base(Fp::new(8)))));
    push(l64.mul(cur[6]));
    push(l64.mul(cur[7]));

    for c in 4..8 {
        push(l95.mul(next[c].sub(cur[c])));
    }

    // --- G. Blocks 4..23: Depth-20 Unlinkable Merkle Path + leaf_index accumulation ---
    push(l127.mul(cur[COL_ACC_IDX])); // acc_leaf_idx starts at 0 before level 0

    let one_minus_bit = Fp2::ONE.sub(next[COL_BIT_A]);
    const MERKLE_LINK_ROWS: [usize; P2_TREE_DEPTH] = [
        127, 159, 191, 223, 255, 287, 319, 351, 383, 415, 447, 479, 511, 543, 575, 607, 639, 671,
        703, 735,
    ];
    let ml = eval_lagrange_batch(z, z_h, &MERKLE_LINK_ROWS);
    let mut sum_merkle_sel = Fp2::ZERO;
    let mut sum_pow2_sel = Fp2::ZERO;
    for lvl in 0..P2_TREE_DEPTH {
        sum_merkle_sel = sum_merkle_sel.add(ml[lvl]);
        sum_pow2_sel = sum_pow2_sel.add(ml[lvl].mul_base(Fp::new(1u64 << lvl)));
    }
    for k in 0..4 {
        push(sum_merkle_sel.mul(one_minus_bit).mul(next[k].sub(cur[k])));
        push(sum_merkle_sel.mul(next[COL_BIT_A]).mul(next[4 + k].sub(cur[k])));
    }
    push(
        sum_merkle_sel
            .mul(next[COL_ACC_IDX].sub(cur[COL_ACC_IDX]))
            .sub(sum_pow2_sel.mul(next[COL_BIT_A])),
    );

    // Terminal Merkle root & leaf_index match at row 767 (end of Block 23)
    for c in 0..4 {
        push(l767.mul(cur[c].sub(Fp2::from_base(pub_in.merkle_root[c]))));
    }
    push(l767.mul(cur[COL_ACC_IDX].sub(cur[COL_CARRY_IDX])));

    // --- H. Blocks 24..25: Output Note 1 Commitment ---
    push(l768.mul(cur[0].sub(cur[COL_CARRY_OUT1])));
    push(l768.mul(cur[1].sub(Fp2::from_base(pub_in.asset_id))));
    push(l768.mul(cur[4].sub(Fp2::from_base(Fp::new(STARK_DOM_NOTE)))));
    push(l768.mul(cur[5].sub(Fp2::from_base(Fp::new(8)))));
    push(l768.mul(cur[6]));
    push(l768.mul(cur[7]));
    for c in 4..8 {
        push(l799.mul(next[c].sub(cur[c])));
    }
    for c in 0..4 {
        push(l831.mul(cur[c].sub(Fp2::from_base(pub_in.out1_commitment[c]))));
    }

    // --- I. Blocks 26..27: Output Note 2 Commitment ---
    push(l832.mul(cur[0].sub(cur[COL_CARRY_OUT2])));
    push(l832.mul(cur[1].sub(Fp2::from_base(pub_in.asset_id))));
    push(l832.mul(cur[4].sub(Fp2::from_base(Fp::new(STARK_DOM_NOTE)))));
    push(l832.mul(cur[5].sub(Fp2::from_base(Fp::new(8)))));
    push(l832.mul(cur[6]));
    push(l832.mul(cur[7]));
    for c in 4..8 {
        push(l863.mul(next[c].sub(cur[c])));
    }
    for c in 0..4 {
        push(l895.mul(cur[c].sub(Fp2::from_base(pub_in.out2_commitment[c]))));
    }

    // --- J. 48-Bit Binary Range Proofs on in_amt, out1_amt, out2_amt (rows 896..944) ---
    push(l896.mul(cur[COL_ACC_IN]));
    push(l896.mul(cur[COL_ACC_OUT1]));
    push(l896.mul(cur[COL_ACC_OUT2]));

    let range_sel = eval_range_selector_sum(z, z_h);
    let two = Fp::new(2);
    push(range_sel.mul(next[COL_ACC_IN].sub(cur[COL_ACC_IN].mul_base(two)).sub(cur[COL_BIT_A])));
    push(range_sel.mul(next[COL_ACC_OUT1].sub(cur[COL_ACC_OUT1].mul_base(two)).sub(cur[COL_BIT_B])));
    push(range_sel.mul(next[COL_ACC_OUT2].sub(cur[COL_ACC_OUT2].mul_base(two)).sub(cur[COL_BIT_C])));

    push(l944.mul(cur[COL_ACC_IN].sub(cur[COL_CARRY_IN])));
    push(l944.mul(cur[COL_ACC_OUT1].sub(cur[COL_CARRY_OUT1])));
    push(l944.mul(cur[COL_ACC_OUT2].sub(cur[COL_CARRY_OUT2])));

    acc
}

/// Fill one 32-row Poseidon2 permutation block starting at `base_row` given initial 8-lane `state`.
#[cfg(feature = "std")]
fn fill_poseidon2_block<H: Sha256Backend>(
    trace: &mut [[Fp; NUM_TRACE_COLS]; TRACE_LEN],
    base_row: usize,
    mut state: [Fp; POSEIDON2_WIDTH],
) -> [Fp; POSEIDON2_WIDTH] {
    for c in 0..POSEIDON2_WIDTH {
        trace[base_row][c] = state[c];
    }
    // Row 0 -> 1: initial external MDS
    external_linear_layer(&mut state);
    for c in 0..POSEIDON2_WIDTH {
        trace[base_row + 1][c] = state[c];
    }
    // Rows 1..=30: 30 Poseidon2 rounds
    for r in 0..POSEIDON2_TOTAL_ROUNDS {
        if r < POSEIDON2_FULL_ROUNDS_HALF
            || r >= POSEIDON2_FULL_ROUNDS_HALF + POSEIDON2_PARTIAL_ROUNDS
        {
            for c in 0..POSEIDON2_WIDTH {
                state[c] = state[c].add(round_constant::<H>(r as u8, c as u8)).pow7();
            }
            external_linear_layer(&mut state);
        } else {
            state[0] = state[0].add(round_constant::<H>(r as u8, 0)).pow7();
            internal_linear_layer(&mut state);
        }
        for c in 0..POSEIDON2_WIDTH {
            trace[base_row + 2 + r][c] = state[c];
        }
    }
    state
}

#[cfg(feature = "std")]
fn build_trace<H: Sha256Backend>(
    pub_in: &SpendPublicInputs,
    w: &SpendWitness,
) -> Result<Box<[[Fp; NUM_TRACE_COLS]; TRACE_LEN]>, StarkError> {
    // Witness pre-checks
    let limit = 1u64 << RANGE_BITS;
    if w.in_amount >= limit || w.out1_amount >= limit || w.out2_amount >= limit {
        return Err(StarkError::InvalidWitness);
    }
    let total_out = w
        .out1_amount
        .checked_add(w.out2_amount)
        .and_then(|v| v.checked_add(pub_in.withdraw_amount))
        .and_then(|v| v.checked_add(pub_in.relayer_fee))
        .ok_or(StarkError::InvalidWitness)?;
    if total_out != w.in_amount {
        return Err(StarkError::InvalidWitness);
    }
    let c_in = stark_note_commitment::<H>(w.in_amount, pub_in.asset_id, w.in_pk_hash, w.in_rho);
    if !p2_verify_merkle_path::<H>(c_in, w.leaf_index, &w.merkle_siblings, pub_in.merkle_root) {
        return Err(StarkError::InvalidWitness);
    }
    if stark_nullifier::<H>(w.sk_seed, w.leaf_index) != pub_in.nullifier {
        return Err(StarkError::InvalidWitness);
    }
    if stark_note_commitment::<H>(w.out1_amount, pub_in.asset_id, w.out1_pk_hash, w.out1_rho)
        != pub_in.out1_commitment
    {
        return Err(StarkError::InvalidWitness);
    }
    if stark_note_commitment::<H>(w.out2_amount, pub_in.asset_id, w.out2_pk_hash, w.out2_rho)
        != pub_in.out2_commitment
    {
        return Err(StarkError::InvalidWitness);
    }

    let mut trace = Box::new([[Fp::ZERO; NUM_TRACE_COLS]; TRACE_LEN]);

    // Populate constant-carry columns across all 1024 rows
    for row in 0..TRACE_LEN {
        trace[row][COL_CARRY_IDX] = Fp::new(w.leaf_index as u64);
        trace[row][COL_CARRY_IN] = Fp::new(w.in_amount);
        trace[row][COL_CARRY_OUT1] = Fp::new(w.out1_amount);
        trace[row][COL_CARRY_OUT2] = Fp::new(w.out2_amount);
    }

    // Blocks 0..1: Nullifier sponge
    let mut st = [
        w.sk_seed[0],
        w.sk_seed[1],
        w.sk_seed[2],
        w.sk_seed[3],
        Fp::new(STARK_DOM_NF),
        Fp::new(5),
        Fp::ZERO,
        Fp::ZERO,
    ];
    st = fill_poseidon2_block::<H>(&mut trace, 0, st);
    st[0] = st[0].add(Fp::new(w.leaf_index as u64));
    let _ = fill_poseidon2_block::<H>(&mut trace, 32, st);

    // Blocks 2..3: Input note commitment sponge
    let mut st_in = [
        Fp::new(w.in_amount),
        pub_in.asset_id,
        w.in_pk_hash[0],
        w.in_pk_hash[1],
        Fp::new(STARK_DOM_NOTE),
        Fp::new(8),
        Fp::ZERO,
        Fp::ZERO,
    ];
    st_in = fill_poseidon2_block::<H>(&mut trace, 64, st_in);
    st_in[0] = st_in[0].add(w.in_pk_hash[2]);
    st_in[1] = st_in[1].add(w.in_pk_hash[3]);
    st_in[2] = st_in[2].add(w.in_rho[0]);
    st_in[3] = st_in[3].add(w.in_rho[1]);
    st_in = fill_poseidon2_block::<H>(&mut trace, 96, st_in);

    // Blocks 4..23: Depth-20 Merkle path
    let mut cur_node = [st_in[0], st_in[1], st_in[2], st_in[3]];
    let mut acc_idx = 0u64;
    for lvl in 0..P2_TREE_DEPTH {
        let base = 32 * (4 + lvl);
        let bit = ((w.leaf_index >> lvl) & 1) as u64;
        acc_idx += bit << lvl;
        trace[base][COL_BIT_A] = Fp::new(bit);
        for r in 0..BLOCK_LEN {
            trace[base + r][COL_ACC_IDX] = Fp::new(acc_idx);
        }
        let sib = w.merkle_siblings[lvl];
        let st_m = if bit == 0 {
            [
                cur_node[0], cur_node[1], cur_node[2], cur_node[3], sib[0], sib[1], sib[2], sib[3],
            ]
        } else {
            [
                sib[0], sib[1], sib[2], sib[3], cur_node[0], cur_node[1], cur_node[2], cur_node[3],
            ]
        };
        let out_m = fill_poseidon2_block::<H>(&mut trace, base, st_m);
        cur_node = [out_m[0], out_m[1], out_m[2], out_m[3]];
    }

    // Blocks 24..25: Output note 1 commitment
    let mut st_o1 = [
        Fp::new(w.out1_amount),
        pub_in.asset_id,
        w.out1_pk_hash[0],
        w.out1_pk_hash[1],
        Fp::new(STARK_DOM_NOTE),
        Fp::new(8),
        Fp::ZERO,
        Fp::ZERO,
    ];
    st_o1 = fill_poseidon2_block::<H>(&mut trace, 768, st_o1);
    st_o1[0] = st_o1[0].add(w.out1_pk_hash[2]);
    st_o1[1] = st_o1[1].add(w.out1_pk_hash[3]);
    st_o1[2] = st_o1[2].add(w.out1_rho[0]);
    st_o1[3] = st_o1[3].add(w.out1_rho[1]);
    let _ = fill_poseidon2_block::<H>(&mut trace, 800, st_o1);

    // Blocks 26..27: Output note 2 commitment
    let mut st_o2 = [
        Fp::new(w.out2_amount),
        pub_in.asset_id,
        w.out2_pk_hash[0],
        w.out2_pk_hash[1],
        Fp::new(STARK_DOM_NOTE),
        Fp::new(8),
        Fp::ZERO,
        Fp::ZERO,
    ];
    st_o2 = fill_poseidon2_block::<H>(&mut trace, 832, st_o2);
    st_o2[0] = st_o2[0].add(w.out2_pk_hash[2]);
    st_o2[1] = st_o2[1].add(w.out2_pk_hash[3]);
    st_o2[2] = st_o2[2].add(w.out2_rho[0]);
    st_o2[3] = st_o2[3].add(w.out2_rho[1]);
    let _ = fill_poseidon2_block::<H>(&mut trace, 864, st_o2);

    // Blocks 28..31: valid dummy Poseidon2 runs on cols 0..7 so Poseidon2 AIR holds uniformly
    for blk in 28..NUM_BLOCKS {
        let _ = fill_poseidon2_block::<H>(&mut trace, blk * BLOCK_LEN, [Fp::ZERO; POSEIDON2_WIDTH]);
    }

    // 48-bit MSB-first range decomposition on rows 896..944
    let mut a_in = 0u64;
    let mut a_o1 = 0u64;
    let mut a_o2 = 0u64;
    for step in 0..RANGE_BITS {
        let row = RANGE_START_ROW + step;
        let shift = (RANGE_BITS - 1 - step) as u32;
        let b_in = (w.in_amount >> shift) & 1;
        let b_o1 = (w.out1_amount >> shift) & 1;
        let b_o2 = (w.out2_amount >> shift) & 1;
        trace[row][COL_BIT_A] = Fp::new(b_in);
        trace[row][COL_BIT_B] = Fp::new(b_o1);
        trace[row][COL_BIT_C] = Fp::new(b_o2);
        trace[row][COL_ACC_IN] = Fp::new(a_in);
        trace[row][COL_ACC_OUT1] = Fp::new(a_o1);
        trace[row][COL_ACC_OUT2] = Fp::new(a_o2);
        a_in = (a_in << 1) | b_in;
        a_o1 = (a_o1 << 1) | b_o1;
        a_o2 = (a_o2 << 1) | b_o2;
    }
    trace[RANGE_START_ROW + RANGE_BITS][COL_ACC_IN] = Fp::new(a_in);
    trace[RANGE_START_ROW + RANGE_BITS][COL_ACC_OUT1] = Fp::new(a_o1);
    trace[RANGE_START_ROW + RANGE_BITS][COL_ACC_OUT2] = Fp::new(a_o2);

    Ok(trace)
}

#[cfg(feature = "std")]
fn build_merkle_tree_u8<H: Sha256Backend>(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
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
fn extract_path(levels: &[Vec<[u8; 32]>], mut idx: usize) -> Vec<[u8; 32]> {
    let mut path = Vec::with_capacity(levels.len() - 1);
    for level in &levels[..levels.len() - 1] {
        path.push(level[idx ^ 1]);
        idx >>= 1;
    }
    path
}

#[cfg(feature = "std")]
fn horner_fp2(coeffs: &[Fp], z: Fp2) -> Fp2 {
    let mut acc = Fp2::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc.mul(z).add(Fp2::from_base(c));
    }
    acc
}

/// Generate a complete pure hash-based DEEP-ALI FRI-STARK proof of unlinkable shielded spend.
#[cfg(feature = "std")]
pub fn prove_spend_stark<H: Sha256Backend>(
    pub_in: &SpendPublicInputs,
    witness: &SpendWitness,
) -> Result<SpendStarkProof, StarkError> {
    let trace = build_trace::<H>(pub_in, witness)?;

    // 1. Interpolate all 19 trace columns & evaluate on 8192-point coset LDE
    let mut trace_coeffs: Vec<Vec<Fp>> = Vec::with_capacity(NUM_TRACE_COLS);
    let mut trace_lde: Vec<Vec<Fp>> = Vec::with_capacity(NUM_TRACE_COLS);
    for c in 0..NUM_TRACE_COLS {
        let mut col: Vec<Fp> = (0..TRACE_LEN).map(|r| trace[r][c]).collect();
        intt_in_place(&mut col);
        let lde = evaluate_coset_lde(&col, FRI_BLOWUP, FRI_COSET_SHIFT);
        trace_coeffs.push(col);
        trace_lde.push(lde);
    }

    // Commit trace rows via SHA-256 Merkle tree
    let mut trace_leaves = Vec::with_capacity(LDE_LEN);
    for i in 0..LDE_LEN {
        let mut row = [Fp::ZERO; NUM_TRACE_COLS];
        for c in 0..NUM_TRACE_COLS {
            row[c] = trace_lde[c][i];
        }
        trace_leaves.push(hash_row_fp::<H, NUM_TRACE_COLS>(b"PQ_STARK_TR_V1", &row));
    }
    let trace_tree = build_merkle_tree_u8::<H>(&trace_leaves);
    let trace_root = trace_tree.last().unwrap()[0];

    let mut ts = Sha256Transcript::new::<H>(b"PQ_SPEND_STARK_V1");
    absorb_public_inputs::<H>(&mut ts, pub_in);
    ts.absorb_bytes::<H>(b"TRACE_ROOT", &trace_root);

    // 2. Squeeze constraint combination challenge `alpha` (use base Fp challenge for Fp quotient chunks!)
    let alpha_fp = ts.squeeze_fp2::<H>(b"ALPHA").c0;
    let alpha = Fp2::from_base(alpha_fp);

    // Evaluate composition quotient Q(x) = C(x) / (x^N - 1) on the 8192-point coset LDE
    let omega_lde = Fp::two_adic_root(LOG_LDE_LEN);
    let mut q_evals = vec![Fp::ZERO; LDE_LEN];
    let mut x = FRI_COSET_SHIFT;
    for i in 0..LDE_LEN {
        let next_i = (i + FRI_BLOWUP) & (LDE_LEN - 1);
        let mut cur = [Fp2::ZERO; NUM_TRACE_COLS];
        let mut next = [Fp2::ZERO; NUM_TRACE_COLS];
        for c in 0..NUM_TRACE_COLS {
            cur[c] = Fp2::from_base(trace_lde[c][i]);
            next[c] = Fp2::from_base(trace_lde[c][next_i]);
        }
        let num = eval_air_constraints_fp2::<H>(Fp2::from_base(x), &cur, &next, pub_in, alpha);
        let zh = x.pow(TRACE_LEN as u64).sub(Fp::ONE);
        q_evals[i] = num.c0.mul(zh.inv().unwrap());
        x = x.mul(omega_lde);
    }

    // Interpolate Q(X) on the coset (`INTT`, then unshift by `FRI_COSET_SHIFT^-k`)
    intt_in_place(&mut q_evals);
    let inv_shift = FRI_COSET_SHIFT.inv().unwrap();
    let mut inv_s = Fp::ONE;
    for coeff in q_evals.iter_mut() {
        *coeff = coeff.mul(inv_s);
        inv_s = inv_s.mul(inv_shift);
    }

    // Verify zero high-degree remainder (degree of Q must be < QUOTIENT_CHUNKS * TRACE_LEN = 7168!)
    for &rem in &q_evals[QUOTIENT_CHUNKS * TRACE_LEN..] {
        if rem != Fp::ZERO {
            return Err(StarkError::OodConstraintMismatch);
        }
    }

    // Split Q(X) into 7 degree-<1024 chunks Q_0..Q_6 and commit their LDE
    let mut q_chunks_coeffs: Vec<Vec<Fp>> = Vec::with_capacity(QUOTIENT_CHUNKS);
    let mut q_chunks_lde: Vec<Vec<Fp>> = Vec::with_capacity(QUOTIENT_CHUNKS);
    for j in 0..QUOTIENT_CHUNKS {
        let chunk = q_evals[j * TRACE_LEN..(j + 1) * TRACE_LEN].to_vec();
        let lde = evaluate_coset_lde(&chunk, FRI_BLOWUP, FRI_COSET_SHIFT);
        q_chunks_coeffs.push(chunk);
        q_chunks_lde.push(lde);
    }

    let mut q_leaves = Vec::with_capacity(LDE_LEN);
    for i in 0..LDE_LEN {
        let mut row = [Fp::ZERO; QUOTIENT_CHUNKS];
        for j in 0..QUOTIENT_CHUNKS {
            row[j] = q_chunks_lde[j][i];
        }
        q_leaves.push(hash_row_fp::<H, QUOTIENT_CHUNKS>(b"PQ_STARK_Q_V1", &row));
    }
    let q_tree = build_merkle_tree_u8::<H>(&q_leaves);
    let quotient_root = q_tree.last().unwrap()[0];
    ts.absorb_bytes::<H>(b"QUOT_ROOT", &quotient_root);

    // 3. Out-Of-Domain (OOD) challenge `z in Fp2`
    let z = ts.squeeze_fp2::<H>(b"OOD_Z");
    let omega_trace = Fp::two_adic_root(LOG_TRACE_LEN);
    let z_next = z.mul_base(omega_trace);

    let mut ood_trace_cur = [Fp2::ZERO; NUM_TRACE_COLS];
    let mut ood_trace_next = [Fp2::ZERO; NUM_TRACE_COLS];
    for c in 0..NUM_TRACE_COLS {
        ood_trace_cur[c] = horner_fp2(&trace_coeffs[c], z);
        ood_trace_next[c] = horner_fp2(&trace_coeffs[c], z_next);
        ts.absorb_fp2::<H>(&[b'T', c as u8], ood_trace_cur[c]);
        ts.absorb_fp2::<H>(&[b'U', c as u8], ood_trace_next[c]);
    }
    let mut ood_quotient = [Fp2::ZERO; QUOTIENT_CHUNKS];
    for j in 0..QUOTIENT_CHUNKS {
        ood_quotient[j] = horner_fp2(&q_chunks_coeffs[j], z);
        ts.absorb_fp2::<H>(&[b'Q', j as u8], ood_quotient[j]);
    }

    // 4. DEEP composition polynomial over Fp2 on the 8192-point coset LDE
    let gamma = ts.squeeze_fp2::<H>(b"DEEP_GAMMA");
    let mut deep_evals = vec![Fp2::ZERO; LDE_LEN];
    let mut x = FRI_COSET_SHIFT;
    for i in 0..LDE_LEN {
        let xf = Fp2::from_base(x);
        let inv_xz = xf.sub(z).inv().unwrap();
        let inv_xzn = xf.sub(z_next).inv().unwrap();

        let mut g_pow = Fp2::ONE;
        let mut sum_z = Fp2::ZERO;
        let mut sum_zn = Fp2::ZERO;
        for c in 0..NUM_TRACE_COLS {
            let tv = Fp2::from_base(trace_lde[c][i]);
            sum_z = sum_z.add(g_pow.mul(tv.sub(ood_trace_cur[c])));
            g_pow = g_pow.mul(gamma);
            sum_zn = sum_zn.add(g_pow.mul(tv.sub(ood_trace_next[c])));
            g_pow = g_pow.mul(gamma);
        }
        for j in 0..QUOTIENT_CHUNKS {
            let qv = Fp2::from_base(q_chunks_lde[j][i]);
            sum_z = sum_z.add(g_pow.mul(qv.sub(ood_quotient[j])));
            g_pow = g_pow.mul(gamma);
        }
        deep_evals[i] = sum_z.mul(inv_xz).add(sum_zn.mul(inv_xzn));
        x = x.mul(omega_lde);
    }

    // 5. Run pure SHA-256 FRI low-degree test on `deep_evals`
    let mut ts_for_queries = ts.clone();
    let fri = fri_prove::<H>(&mut ts, deep_evals, FRI_NUM_QUERIES, STARK_POW_BITS)
        .map_err(StarkError::FriFailed)?;

    // Replay transcript up to query indices to open matching trace & quotient rows!
    for (layer, root) in fri.layer_roots.iter().enumerate() {
        ts_for_queries.absorb_bytes::<H>(&[b'R', layer as u8], root);
        let _ = ts_for_queries.squeeze_fp2::<H>(&[b'B', layer as u8]);
    }
    ts_for_queries.absorb_fp2::<H>(b"FINAL", fri.final_value);
    let _ = ts_for_queries.squeeze_bytes::<H>(b"POW_SEED");
    ts_for_queries.absorb_bytes::<H>(b"POW_NONCE", &fri.pow_nonce.to_le_bytes());

    let mut trace_openings = Vec::with_capacity(FRI_NUM_QUERIES);
    let mut quotient_openings = Vec::with_capacity(FRI_NUM_QUERIES);
    for q in 0..FRI_NUM_QUERIES {
        let pos = ts_for_queries.squeeze_index::<H>(&[b'Q', q as u8], LDE_LEN);
        let mut trow = [Fp::ZERO; NUM_TRACE_COLS];
        for c in 0..NUM_TRACE_COLS {
            trow[c] = trace_lde[c][pos];
        }
        let mut qrow = [Fp::ZERO; QUOTIENT_CHUNKS];
        for j in 0..QUOTIENT_CHUNKS {
            qrow[j] = q_chunks_lde[j][pos];
        }
        trace_openings.push((trow, extract_path(&trace_tree, pos)));
        quotient_openings.push((qrow, extract_path(&q_tree, pos)));
    }

    Ok(SpendStarkProof {
        trace_root,
        quotient_root,
        ood_trace_cur,
        ood_trace_next,
        ood_quotient,
        trace_openings,
        quotient_openings,
        fri,
    })
}

/// Verify a pure hash-based DEEP-ALI FRI-STARK spend proof.
/// Returns total SHA-256 hash calls executed (for exact Solana `sol_sha256` CU benchmarking).
#[cfg(feature = "std")]
pub fn verify_spend_stark<H: Sha256Backend>(
    pub_in: &SpendPublicInputs,
    proof: &SpendStarkProof,
) -> Result<u32, StarkError> {
    if proof.trace_openings.len() != FRI_NUM_QUERIES
        || proof.quotient_openings.len() != FRI_NUM_QUERIES
        || proof.fri.log_domain != LOG_LDE_LEN
    {
        return Err(StarkError::InvalidProofStructure);
    }

    let mut ts = Sha256Transcript::new::<H>(b"PQ_SPEND_STARK_V1");
    absorb_public_inputs::<H>(&mut ts, pub_in);
    ts.absorb_bytes::<H>(b"TRACE_ROOT", &proof.trace_root);

    let alpha_fp = ts.squeeze_fp2::<H>(b"ALPHA").c0;
    let alpha = Fp2::from_base(alpha_fp);
    ts.absorb_bytes::<H>(b"QUOT_ROOT", &proof.quotient_root);

    let z = ts.squeeze_fp2::<H>(b"OOD_Z");
    let omega_trace = Fp::two_adic_root(LOG_TRACE_LEN);
    let z_next = z.mul_base(omega_trace);

    for c in 0..NUM_TRACE_COLS {
        ts.absorb_fp2::<H>(&[b'T', c as u8], proof.ood_trace_cur[c]);
        ts.absorb_fp2::<H>(&[b'U', c as u8], proof.ood_trace_next[c]);
    }
    for j in 0..QUOTIENT_CHUNKS {
        ts.absorb_fp2::<H>(&[b'Q', j as u8], proof.ood_quotient[j]);
    }

    // 1. Verify exact DEEP-ALI algebraic AIR identity at OOD point `z`
    let air_val = eval_air_constraints_fp2::<H>(
        z,
        &proof.ood_trace_cur,
        &proof.ood_trace_next,
        pub_in,
        alpha,
    );
    let mut z_n = z;
    for _ in 0..LOG_TRACE_LEN {
        z_n = z_n.mul(z_n);
    }
    let z_h = z_n.sub(Fp2::ONE);
    let mut q_at_z = Fp2::ZERO;
    let mut z_n_pow = Fp2::ONE;
    for j in 0..QUOTIENT_CHUNKS {
        q_at_z = q_at_z.add(proof.ood_quotient[j].mul(z_n_pow));
        z_n_pow = z_n_pow.mul(z_n);
    }
    if air_val != z_h.mul(q_at_z) {
        return Err(StarkError::OodConstraintMismatch);
    }

    // 2. Verify FRI low-degree test
    let gamma = ts.squeeze_fp2::<H>(b"DEEP_GAMMA");
    let mut ts_for_queries = ts.clone();
    let mut total_sha256 = fri_verify::<H>(&mut ts, &proof.fri, FRI_NUM_QUERIES, STARK_POW_BITS)
        .map_err(StarkError::FriFailed)?;

    // 3. Verify every FRI query's initial `f(x)` matches the SHA-256-committed trace & quotient rows!
    for (layer, root) in proof.fri.layer_roots.iter().enumerate() {
        ts_for_queries.absorb_bytes::<H>(&[b'R', layer as u8], root);
        let _ = ts_for_queries.squeeze_fp2::<H>(&[b'B', layer as u8]);
    }
    ts_for_queries.absorb_fp2::<H>(b"FINAL", proof.fri.final_value);
    let _ = ts_for_queries.squeeze_bytes::<H>(b"POW_SEED");
    ts_for_queries.absorb_bytes::<H>(b"POW_NONCE", &proof.fri.pow_nonce.to_le_bytes());

    let omega_lde = Fp::two_adic_root(LOG_LDE_LEN);
    let half = LDE_LEN / 2;
    for q in 0..FRI_NUM_QUERIES {
        let pos = ts_for_queries.squeeze_index::<H>(&[b'Q', q as u8], LDE_LEN);
        let (trow, tpath) = &proof.trace_openings[q];
        let (qrow, qpath) = &proof.quotient_openings[q];
        if tpath.len() != LOG_LDE_LEN as usize || qpath.len() != LOG_LDE_LEN as usize {
            return Err(StarkError::InvalidProofStructure);
        }

        let t_leaf = hash_row_fp::<H, NUM_TRACE_COLS>(b"PQ_STARK_TR_V1", trow);
        total_sha256 += 1 + LOG_LDE_LEN;
        if !verify_fri_merkle_path::<H>(t_leaf, pos, tpath, &proof.trace_root) {
            return Err(StarkError::InvalidTraceMerklePath);
        }

        let q_leaf = hash_row_fp::<H, QUOTIENT_CHUNKS>(b"PQ_STARK_Q_V1", qrow);
        total_sha256 += 1 + LOG_LDE_LEN;
        if !verify_fri_merkle_path::<H>(q_leaf, pos, qpath, &proof.quotient_root) {
            return Err(StarkError::InvalidQuotientMerklePath);
        }

        // Recompute DEEP(x) at x = shift * omega_lde^pos and check against FRI layer 0 opening
        let x = FRI_COSET_SHIFT.mul(omega_lde.pow(pos as u64));
        let xf = Fp2::from_base(x);
        let inv_xz = xf.sub(z).inv().unwrap();
        let inv_xzn = xf.sub(z_next).inv().unwrap();
        let mut g_pow = Fp2::ONE;
        let mut sum_z = Fp2::ZERO;
        let mut sum_zn = Fp2::ZERO;
        for c in 0..NUM_TRACE_COLS {
            let tv = Fp2::from_base(trow[c]);
            sum_z = sum_z.add(g_pow.mul(tv.sub(proof.ood_trace_cur[c])));
            g_pow = g_pow.mul(gamma);
            sum_zn = sum_zn.add(g_pow.mul(tv.sub(proof.ood_trace_next[c])));
            g_pow = g_pow.mul(gamma);
        }
        for j in 0..QUOTIENT_CHUNKS {
            let qv = Fp2::from_base(qrow[j]);
            sum_z = sum_z.add(g_pow.mul(qv.sub(proof.ood_quotient[j])));
            g_pow = g_pow.mul(gamma);
        }
        let expected_deep = sum_z.mul(inv_xz).add(sum_zn.mul(inv_xzn));
        let actual_deep = if pos >= half {
            proof.fri.queries[q][0].f_neg
        } else {
            proof.fri.queries[q][0].f_pos
        };
        if actual_deep != expected_deep {
            return Err(StarkError::DeepConsistencyMismatch);
        }
    }

    Ok(total_sha256)
}

/// Number of FRI folding layers for `LDE_LEN = 8192` (`log_domain = 13`, `log_blowup = 3` -> `10`).
pub const STARK_FRI_LAYERS: usize = (LOG_LDE_LEN - 3) as usize; // 10

/// Verified header state stored inside Solana's `StarkVerificationBuffer` after `InitStarkBuffer`.
/// `no_std`, fixed-size, zero heap allocations.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VerifiedStarkHeader {
    pub trace_root: [u8; 32],
    pub quotient_root: [u8; 32],
    pub fri_layer_roots: [[u8; 32]; STARK_FRI_LAYERS],
    pub fri_betas: [Fp2; STARK_FRI_LAYERS],
    pub fri_final_value: Fp2,
    pub ood_z: Fp2,
    pub deep_gamma: Fp2,
    pub ood_trace_cur: [Fp2; NUM_TRACE_COLS],
    pub ood_trace_next: [Fp2; NUM_TRACE_COLS],
    pub ood_quotient: [Fp2; QUOTIENT_CHUNKS],
    pub query_positions: [u16; FRI_NUM_QUERIES],
}

/// `no_std` Step 1 (On-chain `InitStarkBuffer`):
/// Recomputes all Fiat-Shamir challenges via `Sha256Backend` (`sol_sha256`), checks PoW grinding,
/// verifies the FULL DEEP-ALI OOD AIR algebraic identity at `z`, and outputs `VerifiedStarkHeader`
/// containing the 28 deterministic query positions for incremental on-chain verification.
#[allow(clippy::too_many_arguments)]
pub fn verify_stark_header_nostd<H: Sha256Backend>(
    pub_in: &SpendPublicInputs,
    trace_root: [u8; 32],
    quotient_root: [u8; 32],
    ood_trace_cur: [Fp2; NUM_TRACE_COLS],
    ood_trace_next: [Fp2; NUM_TRACE_COLS],
    ood_quotient: [Fp2; QUOTIENT_CHUNKS],
    fri_layer_roots: [[u8; 32]; STARK_FRI_LAYERS],
    fri_final_value: Fp2,
    pow_nonce: u64,
) -> Result<VerifiedStarkHeader, StarkError> {
    let mut ts = Sha256Transcript::new::<H>(b"PQ_SPEND_STARK_V1");
    absorb_public_inputs::<H>(&mut ts, pub_in);
    ts.absorb_bytes::<H>(b"TRACE_ROOT", &trace_root);

    let alpha = Fp2::from_base(ts.squeeze_fp2::<H>(b"ALPHA").c0);
    ts.absorb_bytes::<H>(b"QUOT_ROOT", &quotient_root);

    let ood_z = ts.squeeze_fp2::<H>(b"OOD_Z");
    let mut c = 0;
    while c < NUM_TRACE_COLS {
        ts.absorb_fp2::<H>(&[b'T', c as u8], ood_trace_cur[c]);
        ts.absorb_fp2::<H>(&[b'U', c as u8], ood_trace_next[c]);
        c += 1;
    }
    let mut j = 0;
    while j < QUOTIENT_CHUNKS {
        ts.absorb_fp2::<H>(&[b'Q', j as u8], ood_quotient[j]);
        j += 1;
    }

    // 1. Exact DEEP-ALI OOD AIR algebraic identity check
    let air_val = eval_air_constraints_fp2::<H>(ood_z, &ood_trace_cur, &ood_trace_next, pub_in, alpha);
    let mut z_n = ood_z;
    let mut k = 0;
    while k < LOG_TRACE_LEN {
        z_n = z_n.mul(z_n);
        k += 1;
    }
    let z_h = z_n.sub(Fp2::ONE);
    let mut q_at_z = Fp2::ZERO;
    let mut z_n_pow = Fp2::ONE;
    j = 0;
    while j < QUOTIENT_CHUNKS {
        q_at_z = q_at_z.add(ood_quotient[j].mul(z_n_pow));
        z_n_pow = z_n_pow.mul(z_n);
        j += 1;
    }
    if air_val != z_h.mul(q_at_z) {
        return Err(StarkError::OodConstraintMismatch);
    }

    // 2. FRI Fiat-Shamir challenges + PoW grinding check
    let deep_gamma = ts.squeeze_fp2::<H>(b"DEEP_GAMMA");
    let mut fri_betas = [Fp2::ZERO; STARK_FRI_LAYERS];
    let mut layer = 0;
    while layer < STARK_FRI_LAYERS {
        ts.absorb_bytes::<H>(&[b'R', layer as u8], &fri_layer_roots[layer]);
        fri_betas[layer] = ts.squeeze_fp2::<H>(&[b'B', layer as u8]);
        layer += 1;
    }
    ts.absorb_fp2::<H>(b"FINAL", fri_final_value);
    let pow_seed = ts.squeeze_bytes::<H>(b"POW_SEED");
    if STARK_POW_BITS > 0 {
        let mask = (1u64 << STARK_POW_BITS) - 1;
        let h = H::hashv(&[b"PQ_FRI_POW_V1", &pow_seed, &pow_nonce.to_le_bytes()]);
        let mut top = [0u8; 8];
        top.copy_from_slice(&h[..8]);
        if (u64::from_le_bytes(top) & mask) != 0 {
            return Err(StarkError::FriFailed(FriError::PowGrindingFailed));
        }
    }
    ts.absorb_bytes::<H>(b"POW_NONCE", &pow_nonce.to_le_bytes());

    let mut query_positions = [0u16; FRI_NUM_QUERIES];
    let mut q = 0;
    while q < FRI_NUM_QUERIES {
        query_positions[q] = ts.squeeze_index::<H>(&[b'Q', q as u8], LDE_LEN) as u16;
        q += 1;
    }

    Ok(VerifiedStarkHeader {
        trace_root,
        quotient_root,
        fri_layer_roots,
        fri_betas,
        fri_final_value,
        ood_z,
        deep_gamma,
        ood_trace_cur,
        ood_trace_next,
        ood_quotient,
        query_positions,
    })
}

/// `no_std` Step 2 (On-chain `VerifyStarkQuery`, ~114 `sol_sha256` calls per query!):
/// Verifies ONE query `q in 0..28`:
///   - Trace row SHA-256 Merkle path (`13` levels)
///   - Quotient row SHA-256 Merkle path (`13` levels)
///   - Exact DEEP composition consistency at `x = shift * omega_lde^pos`
///   - All 10 FRI folding + SHA-256 Merkle path checks down to `fri_final_value`
#[allow(clippy::too_many_arguments)]
pub fn verify_stark_single_query_nostd<H: Sha256Backend>(
    hdr: &VerifiedStarkHeader,
    query_idx: usize,
    trace_row: &[Fp; NUM_TRACE_COLS],
    trace_siblings: &[[u8; 32]; LOG_LDE_LEN as usize],
    quotient_row: &[Fp; QUOTIENT_CHUNKS],
    quotient_siblings: &[[u8; 32]; LOG_LDE_LEN as usize],
    fri_pos_vals: &[Fp2; STARK_FRI_LAYERS],
    fri_neg_vals: &[Fp2; STARK_FRI_LAYERS],
    // Concatenated FRI Merkle siblings across layers 0..10: lengths 12+11+...+3 = 75 hashes.
    fri_siblings_flat: &[[u8; 32]; 75],
) -> Result<u32, StarkError> {
    if query_idx >= FRI_NUM_QUERIES {
        return Err(StarkError::InvalidProofStructure);
    }
    let pos0 = hdr.query_positions[query_idx] as usize;
    let mut sha_calls = 0u32;

    // 1. Verify trace & quotient SHA-256 Merkle openings
    let t_leaf = hash_row_fp::<H, NUM_TRACE_COLS>(b"PQ_STARK_TR_V1", trace_row);
    sha_calls += 1 + LOG_LDE_LEN;
    if !verify_fri_merkle_path::<H>(t_leaf, pos0, trace_siblings, &hdr.trace_root) {
        return Err(StarkError::InvalidTraceMerklePath);
    }

    let q_leaf = hash_row_fp::<H, QUOTIENT_CHUNKS>(b"PQ_STARK_Q_V1", quotient_row);
    sha_calls += 1 + LOG_LDE_LEN;
    if !verify_fri_merkle_path::<H>(q_leaf, pos0, quotient_siblings, &hdr.quotient_root) {
        return Err(StarkError::InvalidQuotientMerklePath);
    }

    // 2. Verify DEEP(x) matches FRI layer 0 evaluation
    let omega_lde = Fp::two_adic_root(LOG_LDE_LEN);
    let omega_trace = Fp::two_adic_root(LOG_TRACE_LEN);
    let z = hdr.ood_z;
    let z_next = z.mul_base(omega_trace);
    let x0 = FRI_COSET_SHIFT.mul(omega_lde.pow(pos0 as u64));
    let xf = Fp2::from_base(x0);
    let inv_xz = xf.sub(z).inv().unwrap();
    let inv_xzn = xf.sub(z_next).inv().unwrap();

    let mut g_pow = Fp2::ONE;
    let mut sum_z = Fp2::ZERO;
    let mut sum_zn = Fp2::ZERO;
    let mut c = 0;
    while c < NUM_TRACE_COLS {
        let tv = Fp2::from_base(trace_row[c]);
        sum_z = sum_z.add(g_pow.mul(tv.sub(hdr.ood_trace_cur[c])));
        g_pow = g_pow.mul(hdr.deep_gamma);
        sum_zn = sum_zn.add(g_pow.mul(tv.sub(hdr.ood_trace_next[c])));
        g_pow = g_pow.mul(hdr.deep_gamma);
        c += 1;
    }
    let mut j = 0;
    while j < QUOTIENT_CHUNKS {
        let qv = Fp2::from_base(quotient_row[j]);
        sum_z = sum_z.add(g_pow.mul(qv.sub(hdr.ood_quotient[j])));
        g_pow = g_pow.mul(hdr.deep_gamma);
        j += 1;
    }
    let expected_deep = sum_z.mul(inv_xz).add(sum_zn.mul(inv_xzn));
    let half0 = LDE_LEN / 2;
    let actual_deep = if pos0 >= half0 {
        fri_neg_vals[0]
    } else {
        fri_pos_vals[0]
    };
    if actual_deep != expected_deep {
        return Err(StarkError::DeepConsistencyMismatch);
    }

    // 3. Verify all 10 FRI folding layers down to `fri_final_value`
    let mut pos = pos0;
    let mut cur_shift = FRI_COSET_SHIFT;
    let mut cur_log = LOG_LDE_LEN;
    let mut sib_offset = 0usize;
    let mut expected_from_prev: Option<Fp2> = None;

    let mut layer = 0;
    while layer < STARK_FRI_LAYERS {
        let n = 1usize << cur_log;
        let half = n / 2;
        let pair_idx = pos % half;
        let is_upper = pos >= half;
        let depth = (cur_log - 1) as usize;
        let siblings = &fri_siblings_flat[sib_offset..sib_offset + depth];
        sib_offset += depth;

        let leaf_digest = crate::fri::hash_fri_leaf::<H>(fri_pos_vals[layer], fri_neg_vals[layer]);
        sha_calls += 1 + depth as u32;
        if !verify_fri_merkle_path::<H>(leaf_digest, pair_idx, siblings, &hdr.fri_layer_roots[layer]) {
            return Err(StarkError::FriFailed(FriError::InvalidMerklePath));
        }
        if let Some(prev) = expected_from_prev {
            let actual = if is_upper {
                fri_neg_vals[layer]
            } else {
                fri_pos_vals[layer]
            };
            if actual != prev {
                return Err(StarkError::FriFailed(FriError::FoldingMismatch));
            }
        }
        let omega = Fp::two_adic_root(cur_log);
        let x = cur_shift.mul(omega.pow(pair_idx as u64));
        expected_from_prev = Some(crate::fri::fri_fold_pair(
            fri_pos_vals[layer],
            fri_neg_vals[layer],
            x,
            hdr.fri_betas[layer],
        ));
        pos = pair_idx;
        cur_shift = cur_shift.square();
        cur_log -= 1;
        layer += 1;
    }

    if expected_from_prev != Some(hdr.fri_final_value) {
        return Err(StarkError::FriFailed(FriError::FinalPolyMismatch));
    }

    Ok(sha_calls)
}

/// Zero-copy `no_std` single-query verifier reading directly from a raw `3,760`-byte wire slice
/// (keeps Solana sBPF stack frame strictly `< 1,024` bytes, well under the 4,096B hard limit!).
pub fn verify_stark_query_bytes_nostd<H: Sha256Backend>(
    hdr: &VerifiedStarkHeader,
    query_idx: usize,
    raw: &[u8; 3760],
) -> Result<u32, StarkError> {
    if query_idx >= FRI_NUM_QUERIES {
        return Err(StarkError::InvalidProofStructure);
    }
    #[inline]
    fn fp_at(b: &[u8], off: usize) -> Fp {
        let mut x = [0u8; 8];
        x.copy_from_slice(&b[off..off + 8]);
        Fp::new(u64::from_le_bytes(x))
    }
    #[inline]
    fn fp2_at(b: &[u8], off: usize) -> Fp2 {
        Fp2::new(fp_at(b, off), fp_at(b, off + 8))
    }
    #[inline]
    fn hash_at(b: &[u8], off: usize) -> [u8; 32] {
        let mut x = [0u8; 32];
        x.copy_from_slice(&b[off..off + 32]);
        x
    }
    #[inline]
    fn verify_path_raw<H: Sha256Backend>(
        leaf_digest: [u8; 32],
        mut idx: usize,
        raw: &[u8],
        sib_base: usize,
        depth: usize,
        expected_root: &[u8; 32],
    ) -> bool {
        let mut cur = leaf_digest;
        let mut i = 0;
        while i < depth {
            let sib = hash_at(raw, sib_base + i * 32);
            cur = if (idx & 1) == 0 {
                crate::fri::hash_fri_node::<H>(&cur, &sib)
            } else {
                crate::fri::hash_fri_node::<H>(&sib, &cur)
            };
            idx >>= 1;
            i += 1;
        }
        pq_wots_ref::hash::ct_eq_32(&cur, expected_root)
    }

    // Offsets inside the 3,760-byte wire query layout:
    const OFF_TROW: usize = 0; // 19 * 8 = 152
    const OFF_TSIB: usize = 152; // 13 * 32 = 416
    const OFF_QROW: usize = 568; // 7 * 8 = 56
    const OFF_QSIB: usize = 624; // 13 * 32 = 416
    const OFF_FPOS: usize = 1040; // 10 * 16 = 160
    const OFF_FNEG: usize = 1200; // 10 * 16 = 160
    const OFF_FSIB: usize = 1360; // 75 * 32 = 2400

    let pos0 = hdr.query_positions[query_idx] as usize;
    let mut sha_calls = 0u32;

    // 1. Verify trace row & quotient row SHA-256 Merkle paths directly from `raw`
    let t_leaf = H::hashv(&[b"PQ_STARK_TR_V1", &raw[OFF_TROW..OFF_TROW + NUM_TRACE_COLS * 8]]);
    sha_calls += 1 + LOG_LDE_LEN;
    if !verify_path_raw::<H>(t_leaf, pos0, raw, OFF_TSIB, LOG_LDE_LEN as usize, &hdr.trace_root) {
        return Err(StarkError::InvalidTraceMerklePath);
    }

    let q_leaf = H::hashv(&[b"PQ_STARK_Q_V1", &raw[OFF_QROW..OFF_QROW + QUOTIENT_CHUNKS * 8]]);
    sha_calls += 1 + LOG_LDE_LEN;
    if !verify_path_raw::<H>(q_leaf, pos0, raw, OFF_QSIB, LOG_LDE_LEN as usize, &hdr.quotient_root) {
        return Err(StarkError::InvalidQuotientMerklePath);
    }

    // 2. Verify DEEP(x) matches FRI layer 0 evaluation
    let omega_lde = Fp::two_adic_root(LOG_LDE_LEN);
    let omega_trace = Fp::two_adic_root(LOG_TRACE_LEN);
    let z = hdr.ood_z;
    let z_next = z.mul_base(omega_trace);
    let x0 = FRI_COSET_SHIFT.mul(omega_lde.pow(pos0 as u64));
    let xf = Fp2::from_base(x0);
    let inv_xz = xf.sub(z).inv().unwrap();
    let inv_xzn = xf.sub(z_next).inv().unwrap();

    let mut g_pow = Fp2::ONE;
    let mut sum_z = Fp2::ZERO;
    let mut sum_zn = Fp2::ZERO;
    let mut c = 0;
    while c < NUM_TRACE_COLS {
        let tv = Fp2::from_base(fp_at(raw, OFF_TROW + c * 8));
        sum_z = sum_z.add(g_pow.mul(tv.sub(hdr.ood_trace_cur[c])));
        g_pow = g_pow.mul(hdr.deep_gamma);
        sum_zn = sum_zn.add(g_pow.mul(tv.sub(hdr.ood_trace_next[c])));
        g_pow = g_pow.mul(hdr.deep_gamma);
        c += 1;
    }
    let mut j = 0;
    while j < QUOTIENT_CHUNKS {
        let qv = Fp2::from_base(fp_at(raw, OFF_QROW + j * 8));
        sum_z = sum_z.add(g_pow.mul(qv.sub(hdr.ood_quotient[j])));
        g_pow = g_pow.mul(hdr.deep_gamma);
        j += 1;
    }
    let expected_deep = sum_z.mul(inv_xz).add(sum_zn.mul(inv_xzn));
    let half0 = LDE_LEN / 2;
    let actual_deep = if pos0 >= half0 {
        fp2_at(raw, OFF_FNEG)
    } else {
        fp2_at(raw, OFF_FPOS)
    };
    if actual_deep != expected_deep {
        return Err(StarkError::DeepConsistencyMismatch);
    }

    // 3. Verify all 10 FRI folding layers down to `fri_final_value` directly from `raw`
    let mut pos = pos0;
    let mut cur_shift = FRI_COSET_SHIFT;
    let mut cur_log = LOG_LDE_LEN;
    let mut sib_byte_off = OFF_FSIB;
    let mut expected_from_prev: Option<Fp2> = None;

    let mut layer = 0;
    while layer < STARK_FRI_LAYERS {
        let n = 1usize << cur_log;
        let half = n / 2;
        let pair_idx = pos % half;
        let is_upper = pos >= half;
        let depth = (cur_log - 1) as usize;
        let f_pos = fp2_at(raw, OFF_FPOS + layer * 16);
        let f_neg = fp2_at(raw, OFF_FNEG + layer * 16);

        let leaf_digest = crate::fri::hash_fri_leaf::<H>(f_pos, f_neg);
        sha_calls += 1 + depth as u32;
        if !verify_path_raw::<H>(
            leaf_digest,
            pair_idx,
            raw,
            sib_byte_off,
            depth,
            &hdr.fri_layer_roots[layer],
        ) {
            return Err(StarkError::FriFailed(FriError::InvalidMerklePath));
        }
        sib_byte_off += depth * 32;

        if let Some(prev) = expected_from_prev {
            let actual = if is_upper { f_neg } else { f_pos };
            if actual != prev {
                return Err(StarkError::FriFailed(FriError::FoldingMismatch));
            }
        }
        let omega = Fp::two_adic_root(cur_log);
        let x = cur_shift.mul(omega.pow(pair_idx as u64));
        expected_from_prev = Some(crate::fri::fri_fold_pair(
            f_pos,
            f_neg,
            x,
            hdr.fri_betas[layer],
        ));
        pos = pair_idx;
        cur_shift = cur_shift.square();
        cur_log -= 1;
        layer += 1;
    }

    if expected_from_prev != Some(hdr.fri_final_value) {
        return Err(StarkError::FriFailed(FriError::FinalPolyMismatch));
    }

    Ok(sha_calls)
}
