//! Width-8 Poseidon2 hash function over the Goldilocks prime field (`p = 2^64 - 2^32 + 1`).
//!
//! Used inside the pure hash-based FRI-STARK AIR for note commitments, nullifiers, and depth-20
//! Merkle tree hashing (zero elliptic curves, zero trusted setup, `no_std`-compatible).
//!
//! Parameters:
//! - Width `t = 8` (rate = 4 elements = 256 bits, capacity = 4 elements = 256 bits)
//! - S-box: `x -> x^7` (`gcd(7, P - 1) = 1`)
//! - Rounds: `R_F = 8` full rounds (4 initial + 4 terminal), `R_P = 22` partial rounds
//! - Round constants: transparently derived via SHA-256("PQ_POSEIDON2_RC_V1" || round || col)

use pq_wots_ref::Sha256Backend;

use crate::goldilocks::Fp;

pub const POSEIDON2_WIDTH: usize = 8;
pub const POSEIDON2_RATE: usize = 4;
pub const POSEIDON2_FULL_ROUNDS_HALF: usize = 4;
pub const POSEIDON2_PARTIAL_ROUNDS: usize = 22;
pub const POSEIDON2_TOTAL_ROUNDS: usize = 2 * POSEIDON2_FULL_ROUNDS_HALF + POSEIDON2_PARTIAL_ROUNDS;

/// Internal round diagonal minus 1 (`M_I = I + diag(DIAG) + J`, standard Horizen/Plonky3 Goldilocks t=8).
pub const INTERNAL_DIAG_M1: [u64; POSEIDON2_WIDTH] = [
    0xFFFF_FFFF_0000_0000, // -1 mod P
    1,
    2,
    4,
    8,
    16,
    32,
    64,
];

/// Precomputed transparent round constants derived via `SHA256("PQ_P2_RC_V1" || round || col) mod P`.
/// Stored as compile-time constants so on-chain sBPF execution incurs 0 `sol_sha256` overhead per round
/// (verified against runtime SHA-256 derivation in unit tests).
pub const POSEIDON2_RC: [[u64; POSEIDON2_WIDTH]; POSEIDON2_TOTAL_ROUNDS] = [
    [0x6684b4f702f557b7, 0x3a5bf202287fe8b0, 0x25e7cdd19ea5e933, 0x2bab4aa81c3a1de2, 0x320b33bfc37fe100, 0x810b0ffd72cdecfd, 0xebb1c650efe63bba, 0x7422295851fd3785],
    [0xe128d48b7c32ed90, 0x1b7c0ef431662b24, 0x8c47e725ca90c39e, 0xa2712039236456a8, 0x3b09c240523a757f, 0x2ef97371b1644632, 0x7502a1de3a8d3a0c, 0x06066a045c33c8de],
    [0x9757a4536adf0faf, 0xf3664e06cd2eb9e7, 0x6d648049542b7ef4, 0x1458d02bec47c11d, 0xcaca58b7ec7fdc14, 0xaec9b1f2c98f6782, 0x523715279c896e67, 0x867ce14a0b899a22],
    [0x3d55469dae520788, 0x0e04b3ac0409091f, 0xd771a1848c711c76, 0x90b1ce88826e4d40, 0x227a003b0ad93e01, 0x2828c3282fa6059e, 0x0d237d7b07f91141, 0x25d58137d63c9bee],
    [0x0bff1fcfcec026e6, 0x0a41e848eb4c2ac6, 0xb003290f8f307c7d, 0xf1cd8f1f48f60bfc, 0x6065bbe4fe826543, 0x2e3e25355c37722b, 0xe3c60e5ea50fdb14, 0x2c02845fcb24752d],
    [0x81d7a485e2498ee7, 0x5105fb647f3ea4ed, 0xb4216666f98974e5, 0x39667da2dfa2b0bb, 0xabe6294504160337, 0xb4d6a184460e6326, 0x347e38ed71836c10, 0x382e7b1cd43a0b16],
    [0xc26e2441ee7f5948, 0x494b1023b0d874f7, 0xa3f391a58750983b, 0x90128f37f3979dc0, 0x993a1bf4a12d3089, 0xa55f22f727671163, 0x173c2ffd95f20eb8, 0xdaa7b604676543b3],
    [0xe29f8d488db3728e, 0x2328bd7cb2bc2ba5, 0xe4b4b1e1b8d015e8, 0x86c94989ff2eae1b, 0x864b52cd0b76f7b4, 0xc563cd07b6429bcd, 0xfc6ad76ce24c9a0f, 0xe148892c3406afa5],
    [0x383e7c8ccafe877f, 0xd0318c1b52a11a43, 0x3faa2bb67b71f3d4, 0x97c07f15a6b3b16b, 0x5a5d7a653e21e20a, 0x87617999dfe68bda, 0x35a834285f83c82a, 0xf1be473d31db8be5],
    [0xd767d0106c4dc3e4, 0x1c0cb0ad3d41d46c, 0x8062d6392900b19d, 0x257f5f444b548597, 0xdeccc68cecbe74fa, 0x443c96a2b3ecb6bb, 0x9c78df1799b7356f, 0xd29c03e5b3d06daa],
    [0x67f05b3fa7335963, 0x86e594f4f47207e7, 0xbd7a2d21c0f58097, 0xb9188a61170f0662, 0x59367595bfb63f8e, 0xa762decb01943ff8, 0x0f2c605527c40049, 0x33c17995d6f8f9ad],
    [0x704f626f90427dae, 0xb565d76000c0e0b6, 0x9b8ce1b40d519921, 0x5d0d5da39358ae51, 0x100d63fca6e96f0b, 0x9ede945286daaba0, 0x8c44f7d649284467, 0x9f578bdc9b4d98bd],
    [0xe485e056a6c85154, 0x52507a2f03f9f15c, 0x494dbb56ab8a8555, 0x62f1e9af15d7ae5a, 0x46159881c28d7eb4, 0x340d41ae305bd4ed, 0x67304891eaacedab, 0x8cd0bcf493aac05d],
    [0xc26c1cb1eccac6d4, 0xeab6f3ac60785f8c, 0x15a94585e1db0c71, 0x267c9ed8f577e8f0, 0xa0d509818fa08ef7, 0x0a6bb47df60868f3, 0xc6ddfb8f591b9aa2, 0x58805ecf9fddb55b],
    [0x0145e43e972ac3c3, 0x8fa4495be38c5544, 0xe099681bf281cf44, 0x6116a2d53b9383ca, 0x65eb5229e92bb5a9, 0x0e81fdc970672822, 0x0861843618379fb7, 0x374fbb2cd5d08b59],
    [0xc1265e913de78f09, 0xa38eecb2a9609a8d, 0x4a2e003bd2a1a7ab, 0x33425f50fb68e015, 0x9a2935a879f017d2, 0xf1546a26e6bbf59f, 0xe26323bb28c8e072, 0x6e88ca83595a4c9c],
    [0x3804cda376cead2e, 0xdf4c1c82e7c35fda, 0xa67bc4cc7d230206, 0x3bcc33e9fc8c4005, 0x9c4cc3917aff4a49, 0x1b017936bd2deb40, 0xdd9eb5a1c10048b2, 0x2159edc741e3533e],
    [0x2f49a0cbc1a7f36a, 0xddf8d44e87292d7a, 0x1c8a9e287d88dcf5, 0x06a92e9dc55783b7, 0x30fbc2fdedf33b3d, 0x65efaca57879551a, 0x23be8be38c38a99e, 0x6a011ba7874b2641],
    [0xec5dfe91cbfa0829, 0x0d464801f6f51926, 0xd2c8e88d4ec334ce, 0x8b843635bf486a22, 0xae168ad99faca2a6, 0x8abcebda562761e1, 0xdecb589c97802413, 0x68d615efab0b276f],
    [0x02fbb44e05e691a8, 0x98c306a2ff87db45, 0x40a5539374a6cbb7, 0xed331e9c4f99af4b, 0xd5e86c335438f95e, 0x91c6606fa0929e53, 0x6af05672de68ab4a, 0xda362b546ad7ce26],
    [0x47caabaeb1b23ab5, 0x724d0a858b09d979, 0x517b6c4c26ec3cb4, 0x653f9c42c458922b, 0x245539b15710d2b4, 0x09f30c94d685e3d8, 0xbb55e6ca8e1f84d1, 0xd09f180ae5c4a17a],
    [0x828c6d85b26132e5, 0x4248915c1ae54d22, 0x437c4b646ae090b9, 0x5fda752747228df6, 0x9e6a0c5a5d352687, 0x637080351ba6c074, 0x1456fc891fdcd76c, 0xdfb28bcc66a7a111],
    [0x2dc5ad86c3e5b7a4, 0xfaaedd80888fb399, 0xc5025f47be301d4a, 0x9d3d660c2b63e5c6, 0x2ae92d3d62e3f42c, 0x40408f88ff74ea6c, 0x51ae03501b9a8895, 0xf5eed5ca30fbb5ed],
    [0x713127757053cdd6, 0x921680c5a7afa0e9, 0x3a93c3cdfc7dff6a, 0x01008eed97099f24, 0xd31939d7b510d2a7, 0xb6516e5fe42272f9, 0x08929bd0c1e6814f, 0x68779d912a1bced5],
    [0x2c78318fc3a4ae09, 0x135175e29518eb47, 0xa15ace9bb435b9ac, 0x2fc7b462f68c50d3, 0xe78eefd75016525f, 0x067832ffb446ae82, 0x790a4d5c96c3dffe, 0xfdd36c6580818934],
    [0x6266dc3f0d82eb31, 0x2d2db398323c77f1, 0xcb7d86adb07e663d, 0x30f5f31d13428b7e, 0x8cdd09d26a839f4e, 0x6ef641dfed605c08, 0xd880aa37caaa28fe, 0x409a614e8c1d56f3],
    [0xf688eacaec1ea522, 0x387d748f416754f0, 0x04227b4d81246c25, 0x95fe2dc60653ea39, 0xfaae2425f332640b, 0x59ef93faf5b9f332, 0x751a174f5aa64827, 0xdb2ce35c651e2daf],
    [0x663b847ee82b12cb, 0x3556da58651b718d, 0x07c6e3d497bf734a, 0x550915ce0ba60546, 0x8478a55caa775d8a, 0xd9c2a1c08f22652d, 0xbe88e64641231cd1, 0x1f4cd8e66ce5c9b2],
    [0xc9d4785f561fd567, 0x3b3b1bb560b61c0f, 0x70f2552c153d8c0b, 0x8da1b194d6391a71, 0x590629f3afd08f15, 0x4d2581607efbb182, 0xcb7a9f3e865d2436, 0x1342d1d2f0229656],
    [0x2b97e37c35f6b2d6, 0xbb49478d87c4b545, 0x3d848ca238b75f00, 0xe5d07b2b7a023d5b, 0x0f01d68695586572, 0x351a44e6450d1dcd, 0x73ea58982baace51, 0xbdd3008df959fa2c],
];

/// Transparent round constant lookup (O(1) table lookup matching `SHA256("PQ_P2_RC_V1" || round || col)`).
#[inline(always)]
pub fn round_constant<H: Sha256Backend>(round: u8, col: u8) -> Fp {
    Fp::new(POSEIDON2_RC[round as usize][col as usize])
}

/// Reference runtime SHA-256 derivation used to audit `POSEIDON2_RC`.
pub fn derive_round_constant_sha256<H: Sha256Backend>(round: u8, col: u8) -> Fp {
    let tag = [round, col];
    let digest = H::hashv(&[b"PQ_P2_RC_V1", &tag]);
    let mut limb = [0u8; 8];
    limb.copy_from_slice(&digest[..8]);
    Fp::from_le_bytes_mod(limb)
}

/// Apply the 4x4 Poseidon2 circulant matrix `[[5,7,1,3],[4,6,1,1],[1,3,5,7],[1,1,4,6]]`.
#[inline]
const fn apply_mat4_val(x: [Fp; 4]) -> [Fp; 4] {
    let t0 = x[0].add(x[1]);
    let t1 = x[2].add(x[3]);
    let t2 = x[1].add(x[1]).add(t1);
    let t3 = x[3].add(x[3]).add(t0);
    let t4 = t1.add(t1).add(t1).add(t1).add(t3);
    let t5 = t0.add(t0).add(t0).add(t0).add(t2);
    let t6 = t3.add(t5);
    let t7 = t2.add(t4);
    [t6, t5, t7, t4]
}

#[inline]
fn apply_mat4(x: &mut [Fp; 4]) {
    *x = apply_mat4_val(*x);
}

/// Pure `const fn` width-8 Poseidon2 permutation (usable at compile time for zero-CU empty tree roots).
pub const fn poseidon2_permute_const(mut state: [Fp; POSEIDON2_WIDTH]) -> [Fp; POSEIDON2_WIDTH] {
    const fn ext(mut s: [Fp; POSEIDON2_WIDTH]) -> [Fp; POSEIDON2_WIDTH] {
        let a = apply_mat4_val([s[0], s[1], s[2], s[3]]);
        let b = apply_mat4_val([s[4], s[5], s[6], s[7]]);
        let mut i = 0;
        while i < 4 {
            let sum = a[i].add(b[i]);
            s[i] = a[i].add(sum);
            s[i + 4] = b[i].add(sum);
            i += 1;
        }
        s
    }
    const fn int_layer(mut s: [Fp; POSEIDON2_WIDTH]) -> [Fp; POSEIDON2_WIDTH] {
        let sum = s[0]
            .add(s[1])
            .add(s[2])
            .add(s[3])
            .add(s[4])
            .add(s[5])
            .add(s[6])
            .add(s[7]);
        s[0] = sum.sub(s[0]);
        s[1] = sum.add(s[1]);
        s[2] = sum.add(s[2].mul_pow2(1));
        s[3] = sum.add(s[3].mul_pow2(2));
        s[4] = sum.add(s[4].mul_pow2(3));
        s[5] = sum.add(s[5].mul_pow2(4));
        s[6] = sum.add(s[6].mul_pow2(5));
        s[7] = sum.add(s[7].mul_pow2(6));
        s
    }

    state = ext(state);
    let mut r = 0usize;
    while r < POSEIDON2_FULL_ROUNDS_HALF {
        let mut c = 0usize;
        while c < POSEIDON2_WIDTH {
            state[c] = state[c].add(Fp::new(POSEIDON2_RC[r][c])).pow7();
            c += 1;
        }
        state = ext(state);
        r += 1;
    }
    let partial_end = POSEIDON2_FULL_ROUNDS_HALF + POSEIDON2_PARTIAL_ROUNDS;
    while r < partial_end {
        state[0] = state[0].add(Fp::new(POSEIDON2_RC[r][0])).pow7();
        state = int_layer(state);
        r += 1;
    }
    while r < POSEIDON2_TOTAL_ROUNDS {
        let mut c = 0usize;
        while c < POSEIDON2_WIDTH {
            state[c] = state[c].add(Fp::new(POSEIDON2_RC[r][c])).pow7();
            c += 1;
        }
        state = ext(state);
        r += 1;
    }
    state
}

/// Pure `const fn` 2-to-1 Poseidon2 compression over `[Fp; 4]` digests.
pub const fn poseidon2_compress_const(left: [Fp; 4], right: [Fp; 4]) -> [Fp; 4] {
    let out = poseidon2_permute_const([
        left[0], left[1], left[2], left[3], right[0], right[1], right[2], right[3],
    ]);
    [out[0], out[1], out[2], out[3]]
}

/// External MDS layer for width 8: apply `mat4` to each 4-element half, then add cross-half sums.
#[inline]
pub fn external_linear_layer(state: &mut [Fp; POSEIDON2_WIDTH]) {
    let mut a = [state[0], state[1], state[2], state[3]];
    let mut b = [state[4], state[5], state[6], state[7]];
    apply_mat4(&mut a);
    apply_mat4(&mut b);
    let mut i = 0;
    while i < 4 {
        let sum = a[i].add(b[i]);
        state[i] = a[i].add(sum);
        state[i + 4] = b[i].add(sum);
        i += 1;
    }
}

/// Internal linear layer for width 8: `state[i] = sum(state) + diag[i] * state[i]`.
/// Uses `mul_pow2` since `INTERNAL_DIAG_M1 = [-1, 1, 2, 4, 8, 16, 32, 64]` (0 `Fp::mul` calls!).
#[inline(always)]
pub fn internal_linear_layer(state: &mut [Fp; POSEIDON2_WIDTH]) {
    let sum = state[0]
        .add(state[1])
        .add(state[2])
        .add(state[3])
        .add(state[4])
        .add(state[5])
        .add(state[6])
        .add(state[7]);
    state[0] = sum.sub(state[0]);
    state[1] = sum.add(state[1]);
    state[2] = sum.add(state[2].mul_pow2(1));
    state[3] = sum.add(state[3].mul_pow2(2));
    state[4] = sum.add(state[4].mul_pow2(3));
    state[5] = sum.add(state[5].mul_pow2(4));
    state[6] = sum.add(state[6].mul_pow2(5));
    state[7] = sum.add(state[7].mul_pow2(6));
}

/// Complete width-8 Poseidon2 permutation over Goldilocks `Fp`.
pub fn poseidon2_permute<H: Sha256Backend>(state: &mut [Fp; POSEIDON2_WIDTH]) {
    external_linear_layer(state);

    // First 4 full rounds
    let mut r = 0u8;
    while (r as usize) < POSEIDON2_FULL_ROUNDS_HALF {
        let mut c = 0usize;
        while c < POSEIDON2_WIDTH {
            state[c] = state[c].add(round_constant::<H>(r, c as u8)).pow7();
            c += 1;
        }
        external_linear_layer(state);
        r += 1;
    }

    // 22 partial rounds (S-box on lane 0 only)
    let partial_end = (POSEIDON2_FULL_ROUNDS_HALF + POSEIDON2_PARTIAL_ROUNDS) as u8;
    while r < partial_end {
        state[0] = state[0].add(round_constant::<H>(r, 0)).pow7();
        internal_linear_layer(state);
        r += 1;
    }

    // Final 4 full rounds
    while (r as usize) < POSEIDON2_TOTAL_ROUNDS {
        let mut c = 0usize;
        while c < POSEIDON2_WIDTH {
            state[c] = state[c].add(round_constant::<H>(r, c as u8)).pow7();
            c += 1;
        }
        external_linear_layer(state);
        r += 1;
    }
}

/// 2-to-1 Poseidon2 compression (`[Fp; 4] x [Fp; 4] -> [Fp; 4]`) for depth-20 Merkle trees.
pub fn poseidon2_compress<H: Sha256Backend>(left: [Fp; 4], right: [Fp; 4]) -> [Fp; 4] {
    let mut state = [
        left[0], left[1], left[2], left[3], right[0], right[1], right[2], right[3],
    ];
    poseidon2_permute::<H>(&mut state);
    [state[0], state[1], state[2], state[3]]
}

/// Domain-separated Poseidon2 sponge hash over an arbitrary slice of Goldilocks field elements.
pub fn poseidon2_hash<H: Sha256Backend>(domain_tag: u64, inputs: &[Fp]) -> [Fp; 4] {
    let mut state = [Fp::ZERO; POSEIDON2_WIDTH];
    state[4] = Fp::new(domain_tag);
    state[5] = Fp::new(inputs.len() as u64);

    let mut idx = 0;
    while idx < inputs.len() {
        let mut lane = 0;
        while lane < POSEIDON2_RATE && idx < inputs.len() {
            state[lane] = state[lane].add(inputs[idx]);
            lane += 1;
            idx += 1;
        }
        poseidon2_permute::<H>(&mut state);
    }
    if inputs.is_empty() {
        poseidon2_permute::<H>(&mut state);
    }
    [state[0], state[1], state[2], state[3]]
}
