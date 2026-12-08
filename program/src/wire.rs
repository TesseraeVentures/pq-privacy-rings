//! Compact, zero-allocation little-endian wire decoders for all Pinocchio PQ Privacy Rings
//! instructions, keeping EVERY transaction payload strictly under Solana's 1,232-byte legacy MTU.

#[cfg(not(target_os = "solana"))]
use pq_core::spend_stark::LOG_LDE_LEN;
use pq_core::{
    goldilocks::{Fp, Fp2},
    spend_stark::{SpendPublicInputs, NUM_TRACE_COLS, QUOTIENT_CHUNKS, STARK_FRI_LAYERS},
};

/// Exact serialized size of `InitStarkBuffer` header payload (uploaded in 2 chunks of 656 bytes):
/// - `SpendPublicInputs`: asset_id(8) + merkle_root(32) + nullifier(32) + out1(32) + out2(32) +
///                        withdraw_amount(8) + relayer_fee(8) + spend_msg_hash(32) = 184 bytes
/// - `trace_root(32) + quotient_root(32)` = 64 bytes
/// - `ood_trace_cur(19*16=304) + ood_trace_next(19*16=304) + ood_quotient(7*16=112)` = 720 bytes
/// - `fri_layer_roots(10*32=320) + fri_final_value(16) + pow_nonce(8)` = 344 bytes
/// Total = 1,312 bytes -> 2 MTU-safe chunks of 656 bytes each!
pub const STARK_HEADER_BYTES: usize = 184 + 64 + 720 + 344; // 1,312
pub const STARK_HEADER_CHUNK_BYTES: usize = 656;
pub const STARK_HEADER_CHUNKS: usize = 2;

/// Exact serialized size of one FRI query opening (uploaded in 5 MTU-safe chunks of <= 768 bytes):
/// - `trace_row(19*8=152) + trace_sibs(13*32=416)` = 568 bytes
/// - `quot_row(7*8=56) + quot_sibs(13*32=416)` = 472 bytes
/// - `fri_pos(10*16=160) + fri_neg(10*16=160) + fri_sibs(75*32=2400)` = 2,720 bytes
/// Total = 3,760 bytes -> 5 chunks (4 x 768B + 1 x 688B = 3,760B)
pub const STARK_QUERY_BYTES: usize = 568 + 472 + 2720; // 3,760
pub const STARK_QUERY_CHUNK_BYTES: usize = 768;
pub const STARK_QUERY_CHUNKS: usize = 5;

#[inline]
pub fn read_u32(buf: &[u8], off: &mut usize) -> Option<u32> {
    if *off + 4 > buf.len() {
        return None;
    }
    let mut b = [0u8; 4];
    b.copy_from_slice(&buf[*off..*off + 4]);
    *off += 4;
    Some(u32::from_le_bytes(b))
}

#[inline]
pub fn read_u64(buf: &[u8], off: &mut usize) -> Option<u64> {
    if *off + 8 > buf.len() {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[*off..*off + 8]);
    *off += 8;
    Some(u64::from_le_bytes(b))
}

#[inline]
pub fn read_32(buf: &[u8], off: &mut usize) -> Option<[u8; 32]> {
    if *off + 32 > buf.len() {
        return None;
    }
    let mut b = [0u8; 32];
    b.copy_from_slice(&buf[*off..*off + 32]);
    *off += 32;
    Some(b)
}

#[inline]
pub fn read_fp(buf: &[u8], off: &mut usize) -> Option<Fp> {
    Some(Fp::new(read_u64(buf, off)?))
}

#[inline]
pub fn read_fp4(buf: &[u8], off: &mut usize) -> Option<[Fp; 4]> {
    Some([
        read_fp(buf, off)?,
        read_fp(buf, off)?,
        read_fp(buf, off)?,
        read_fp(buf, off)?,
    ])
}

#[inline]
pub fn read_fp2(buf: &[u8], off: &mut usize) -> Option<Fp2> {
    Some(Fp2::new(read_fp(buf, off)?, read_fp(buf, off)?))
}

pub struct DecodedStarkHeader {
    pub pub_in: SpendPublicInputs,
    pub trace_root: [u8; 32],
    pub quotient_root: [u8; 32],
    pub ood_trace_cur: [Fp2; NUM_TRACE_COLS],
    pub ood_trace_next: [Fp2; NUM_TRACE_COLS],
    pub ood_quotient: [Fp2; QUOTIENT_CHUNKS],
    pub fri_layer_roots: [[u8; 32]; STARK_FRI_LAYERS],
    pub fri_final_value: Fp2,
    pub pow_nonce: u64,
}

pub fn decode_stark_header(buf: &[u8; STARK_HEADER_BYTES]) -> Option<DecodedStarkHeader> {
    let mut off = 0usize;
    let pub_in = SpendPublicInputs {
        asset_id: read_fp(buf, &mut off)?,
        merkle_root: read_fp4(buf, &mut off)?,
        nullifier: read_fp4(buf, &mut off)?,
        out1_commitment: read_fp4(buf, &mut off)?,
        out2_commitment: read_fp4(buf, &mut off)?,
        withdraw_amount: read_u64(buf, &mut off)?,
        relayer_fee: read_u64(buf, &mut off)?,
        spend_msg_hash: read_32(buf, &mut off)?,
    };
    let trace_root = read_32(buf, &mut off)?;
    let quotient_root = read_32(buf, &mut off)?;
    let mut ood_trace_cur = [Fp2::ZERO; NUM_TRACE_COLS];
    let mut i = 0;
    while i < NUM_TRACE_COLS {
        ood_trace_cur[i] = read_fp2(buf, &mut off)?;
        i += 1;
    }
    let mut ood_trace_next = [Fp2::ZERO; NUM_TRACE_COLS];
    i = 0;
    while i < NUM_TRACE_COLS {
        ood_trace_next[i] = read_fp2(buf, &mut off)?;
        i += 1;
    }
    let mut ood_quotient = [Fp2::ZERO; QUOTIENT_CHUNKS];
    i = 0;
    while i < QUOTIENT_CHUNKS {
        ood_quotient[i] = read_fp2(buf, &mut off)?;
        i += 1;
    }
    let mut fri_layer_roots = [[0u8; 32]; STARK_FRI_LAYERS];
    i = 0;
    while i < STARK_FRI_LAYERS {
        fri_layer_roots[i] = read_32(buf, &mut off)?;
        i += 1;
    }
    let fri_final_value = read_fp2(buf, &mut off)?;
    let pow_nonce = read_u64(buf, &mut off)?;
    debug_assert_eq!(off, STARK_HEADER_BYTES);
    Some(DecodedStarkHeader {
        pub_in,
        trace_root,
        quotient_root,
        ood_trace_cur,
        ood_trace_next,
        ood_quotient,
        fri_layer_roots,
        fri_final_value,
        pow_nonce,
    })
}

/// Zero-copy wire verification reads directly from `&[u8; STARK_QUERY_BYTES]` via
/// `pq_core::spend_stark::verify_stark_query_bytes_nostd` (no 3.7KB stack copies on sBPF).

/// Host/SDK encoder matching `decode_stark_header` byte-for-byte.
#[cfg(not(target_os = "solana"))]
pub fn encode_stark_header(
    pub_in: &SpendPublicInputs,
    trace_root: &[u8; 32],
    quotient_root: &[u8; 32],
    ood_trace_cur: &[Fp2; NUM_TRACE_COLS],
    ood_trace_next: &[Fp2; NUM_TRACE_COLS],
    ood_quotient: &[Fp2; QUOTIENT_CHUNKS],
    fri_layer_roots: &[[u8; 32]; STARK_FRI_LAYERS],
    fri_final_value: Fp2,
    pow_nonce: u64,
) -> [u8; STARK_HEADER_BYTES] {
    let mut out = [0u8; STARK_HEADER_BYTES];
    let mut off = 0usize;
    let mut push = |bytes: &[u8]| {
        out[off..off + bytes.len()].copy_from_slice(bytes);
        off += bytes.len();
    };
    push(&pub_in.asset_id.to_le_bytes());
    for f in &pub_in.merkle_root {
        push(&f.to_le_bytes());
    }
    for f in &pub_in.nullifier {
        push(&f.to_le_bytes());
    }
    for f in &pub_in.out1_commitment {
        push(&f.to_le_bytes());
    }
    for f in &pub_in.out2_commitment {
        push(&f.to_le_bytes());
    }
    push(&pub_in.withdraw_amount.to_le_bytes());
    push(&pub_in.relayer_fee.to_le_bytes());
    push(&pub_in.spend_msg_hash);
    push(trace_root);
    push(quotient_root);
    for v in ood_trace_cur {
        push(&v.to_le_bytes());
    }
    for v in ood_trace_next {
        push(&v.to_le_bytes());
    }
    for v in ood_quotient {
        push(&v.to_le_bytes());
    }
    for r in fri_layer_roots {
        push(r);
    }
    push(&fri_final_value.to_le_bytes());
    push(&pow_nonce.to_le_bytes());
    debug_assert_eq!(off, STARK_HEADER_BYTES);
    out
}

/// Host/SDK encoder matching `decode_stark_query` byte-for-byte.
#[cfg(not(target_os = "solana"))]
pub fn encode_stark_query(
    trace_row: &[Fp; NUM_TRACE_COLS],
    trace_siblings: &[[u8; 32]; LOG_LDE_LEN as usize],
    quotient_row: &[Fp; QUOTIENT_CHUNKS],
    quotient_siblings: &[[u8; 32]; LOG_LDE_LEN as usize],
    fri_pos: &[Fp2; STARK_FRI_LAYERS],
    fri_neg: &[Fp2; STARK_FRI_LAYERS],
    fri_siblings_flat: &[[u8; 32]; 75],
) -> [u8; STARK_QUERY_BYTES] {
    let mut out = [0u8; STARK_QUERY_BYTES];
    let mut off = 0usize;
    let mut push = |bytes: &[u8]| {
        out[off..off + bytes.len()].copy_from_slice(bytes);
        off += bytes.len();
    };
    for v in trace_row {
        push(&v.to_le_bytes());
    }
    for s in trace_siblings {
        push(s);
    }
    for v in quotient_row {
        push(&v.to_le_bytes());
    }
    for s in quotient_siblings {
        push(s);
    }
    for v in fri_pos {
        push(&v.to_le_bytes());
    }
    for v in fri_neg {
        push(&v.to_le_bytes());
    }
    for s in fri_siblings_flat {
        push(s);
    }
    debug_assert_eq!(off, STARK_QUERY_BYTES);
    out
}
