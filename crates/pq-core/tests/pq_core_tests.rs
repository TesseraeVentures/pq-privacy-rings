use pq_core::fri::{
    fri_prove, fri_verify, FriError, Sha256Transcript, FRI_BLOWUP, FRI_COSET_SHIFT, FRI_NUM_QUERIES,
};
use pq_core::goldilocks::{evaluate_coset_lde, intt_in_place, ntt_in_place, Fp, Fp2, GOLDILOCKS_P};
use pq_core::poseidon2::{poseidon2_compress, poseidon2_hash};
use pq_core::seal::{
    open_note, seal_note_with_seed, sealed_notes_batch_hash, MlKemViewingKeypair, NotePlaintext,
    SealError, SEALED_NOTE_BYTES,
};
use pq_wots_ref::{compute_note_commitment, HostSha256};

#[test]
fn goldilocks_field_and_ntt_roundtrip() {
    let a = Fp::new(GOLDILOCKS_P - 1);
    let b = Fp::new(123_456_789_012_345);
    assert_eq!(a.add(Fp::ONE), Fp::ZERO);
    assert_eq!(b.mul(b.inv().unwrap()), Fp::ONE);

    let x = Fp2::new(Fp::new(42), Fp::new(999_999_937));
    assert_eq!(x.mul(x.inv().unwrap()), Fp2::ONE);

    // Primitive 2^8-th root of unity check
    let w8 = Fp::two_adic_root(8);
    assert_eq!(w8.pow(256), Fp::ONE);
    assert_ne!(w8.pow(128), Fp::ONE);

    // NTT / INTT exact roundtrip on 64 elements
    let orig: Vec<Fp> = (0..64u64).map(|i| Fp::new(i * 1_000_003 + 7)).collect();
    let mut buf = orig.clone();
    ntt_in_place(&mut buf);
    assert_ne!(buf, orig);
    intt_in_place(&mut buf);
    assert_eq!(buf, orig);

    // Coset LDE consistency: evaluate at shift * omega^0 == Horner(coeffs, shift)
    let shift = Fp::new(7);
    let lde = evaluate_coset_lde(&orig, 4, shift);
    let mut horner = Fp::ZERO;
    for &c in orig.iter().rev() {
        horner = horner.mul(shift).add(c);
    }
    assert_eq!(lde[0], horner);
}

#[test]
fn poseidon2_determinism_and_avalanche() {
    let a = [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
    let b = [Fp::new(5), Fp::new(6), Fp::new(7), Fp::new(8)];
    let h1 = poseidon2_compress::<HostSha256>(a, b);
    let h2 = poseidon2_compress::<HostSha256>(a, b);
    assert_eq!(h1, h2);

    let b_diff = [Fp::new(5), Fp::new(6), Fp::new(7), Fp::new(9)];
    let h3 = poseidon2_compress::<HostSha256>(a, b_diff);
    assert_ne!(h1, h3);

    let s1 = poseidon2_hash::<HostSha256>(1, &[Fp::new(100), Fp::new(200)]);
    let s2 = poseidon2_hash::<HostSha256>(2, &[Fp::new(100), Fp::new(200)]);
    assert_ne!(s1, s2);
}

#[test]
fn ml_kem_768_note_sealing_roundtrip_and_aad_binding() {
    let kp = MlKemViewingKeypair::from_seed([0x12u8; 32], [0x34u8; 32]);
    let mint = [0xAAu8; 32];
    let pk_hash = [0xBBu8; 32];
    let rho = [0xCCu8; 32];
    let pk_seed = [0xDDu8; 32];
    let amount = 42_500_000u64;

    let commitment = compute_note_commitment::<HostSha256>(amount, &mint, &pk_hash, &rho);
    let pt = NotePlaintext {
        amount,
        leaf_index: 17,
        rho,
        pk_seed,
    };

    let sealed = seal_note_with_seed(&kp.ek, &commitment, &mint, &pt, &[0x55u8; 32])
        .expect("ML-KEM-768 seal must succeed");
    let raw = sealed.to_bytes();
    assert_eq!(raw.len(), SEALED_NOTE_BYTES);

    let opened = open_note(&kp.dk, &commitment, &mint, &sealed).expect("recipient must open note");
    assert_eq!(opened, pt);

    // Wrong commitment AAD must fail AEAD authentication
    let mut bad_comm = commitment;
    bad_comm[0] ^= 1;
    assert_eq!(
        open_note(&kp.dk, &bad_comm, &mint, &sealed),
        Err(SealError::AeadFailed)
    );

    // Wrong recipient decapsulation key must fail AEAD authentication (implicit rejection in ML-KEM)
    let other_kp = MlKemViewingKeypair::from_seed([0x99u8; 32], [0x88u8; 32]);
    assert_eq!(
        open_note(&other_kp.dk, &commitment, &mint, &sealed),
        Err(SealError::AeadFailed)
    );

    // Batch binding digest
    let h1 = sealed_notes_batch_hash(&raw, &[]);
    let h2 = sealed_notes_batch_hash(&[], &raw);
    assert_ne!(h1, h2);
}

#[test]
fn pure_hash_fri_proves_low_degree_and_rejects_high_degree_or_tamper() {
    // Low-degree polynomial of degree < 64 evaluated on 64 * 8 = 512 coset domain
    let coeffs: Vec<Fp> = (0..64u64).map(|i| Fp::new(i * 9_999_991 + 13)).collect();
    let evals_fp = evaluate_coset_lde(&coeffs, FRI_BLOWUP, FRI_COSET_SHIFT);
    let evals: Vec<Fp2> = evals_fp.into_iter().map(Fp2::from_base).collect();

    let mut prover_ts = Sha256Transcript::new::<HostSha256>(b"PQ_RING_TEST");
    let proof = fri_prove::<HostSha256>(&mut prover_ts, evals, FRI_NUM_QUERIES, 12)
        .expect("FRI prove must succeed");

    let mut verifier_ts = Sha256Transcript::new::<HostSha256>(b"PQ_RING_TEST");
    let sha256_calls = fri_verify::<HostSha256>(&mut verifier_ts, &proof, FRI_NUM_QUERIES, 12)
        .expect("valid FRI proof must verify");
    // Sanity check: compact SHA-256 call count suitable for Solana sBPF sol_sha256
    assert!(sha256_calls > 100 && sha256_calls < 3_000, "sha256_calls={sha256_calls}");

    // Tampered leaf evaluation must fail Merkle path check
    let mut bad_proof = proof.clone();
    bad_proof.queries[0][0].f_pos.c0 = bad_proof.queries[0][0].f_pos.c0.add(Fp::ONE);
    let mut bad_ts = Sha256Transcript::new::<HostSha256>(b"PQ_RING_TEST");
    assert_eq!(
        fri_verify::<HostSha256>(&mut bad_ts, &bad_proof, FRI_NUM_QUERIES, 12),
        Err(FriError::InvalidMerklePath)
    );

    // High-degree (random) vector must fail final constant check!
    let random_evals: Vec<Fp2> = (0..512u64)
        .map(|i| Fp2::new(Fp::new(i.wrapping_mul(0x9E37_79B9_7F4A_7C15)), Fp::new(i + 1)))
        .collect();
    let mut cheat_prover_ts = Sha256Transcript::new::<HostSha256>(b"PQ_RING_CHEAT");
    let cheat_proof = fri_prove::<HostSha256>(&mut cheat_prover_ts, random_evals, FRI_NUM_QUERIES, 4)
        .expect("prover emits dishonest proof");
    let mut cheat_verifier_ts = Sha256Transcript::new::<HostSha256>(b"PQ_RING_CHEAT");
    assert_eq!(
        fri_verify::<HostSha256>(&mut cheat_verifier_ts, &cheat_proof, FRI_NUM_QUERIES, 4),
        Err(FriError::FinalPolyMismatch)
    );
}
