use pq_core::fri::{
    fri_prove, fri_verify, FriError, Sha256Transcript, FRI_BLOWUP, FRI_COSET_SHIFT, FRI_NUM_QUERIES,
};
use pq_core::goldilocks::{evaluate_coset_lde, intt_in_place, ntt_in_place, Fp, Fp2, GOLDILOCKS_P};
use pq_core::poseidon2::{
    derive_round_constant_sha256, poseidon2_compress, poseidon2_hash, POSEIDON2_RC,
    POSEIDON2_TOTAL_ROUNDS, POSEIDON2_WIDTH,
};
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

    // Audit every single compile-time round constant against SHA256("PQ_P2_RC_V1" || round || col)
    for r in 0..POSEIDON2_TOTAL_ROUNDS {
        for c in 0..POSEIDON2_WIDTH {
            assert_eq!(
                Fp::new(POSEIDON2_RC[r][c]),
                derive_round_constant_sha256::<HostSha256>(r as u8, c as u8)
            );
        }
    }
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

#[test]
fn spend_stark_proves_depth20_unlinkable_membership_and_rejects_forgery() {
    use pq_core::p2_tree::{p2_zero_hashes, Poseidon2MerkleTree, P2_TREE_DEPTH};
    use pq_core::poseidon2::poseidon2_compress;
    use pq_core::spend_stark::{
        mint_to_asset_id, prove_spend_stark, stark_note_commitment, stark_nullifier,
        verify_spend_stark, SpendPublicInputs, SpendWitness, StarkError,
    };
    use std::time::Instant;

    let mint = [0xABu8; 32];
    let asset_id = mint_to_asset_id::<HostSha256>(&mint);
    let mut tree = Poseidon2MerkleTree::new::<HostSha256>();
    let zeros = p2_zero_hashes::<HostSha256>();

    // Populate 11 shielded notes; we will unlinkably spend leaf #7!
    let target_idx = 7usize;
    let sk_seed = [Fp::new(0x1111), Fp::new(0x2222), Fp::new(0x3333), Fp::new(0x4444)];
    let in_pk = [Fp::new(0xAAAA), Fp::new(0xBBBB), Fp::new(0xCCCC), Fp::new(0xDDDD)];
    let in_rho = [Fp::new(0x5555), Fp::new(0x6666)];
    let in_amount = 10_000_000u64;

    let mut leaves = Vec::new();
    for i in 0..11usize {
        let c = if i == target_idx {
            stark_note_commitment::<HostSha256>(in_amount, asset_id, in_pk, in_rho)
        } else {
            stark_note_commitment::<HostSha256>(
                1_000_000 * (i as u64 + 1),
                asset_id,
                [Fp::new(i as u64); 4],
                [Fp::new(i as u64 + 99); 2],
            )
        };
        let (idx, _) = tree.insert::<HostSha256>(c).unwrap();
        assert_eq!(idx as usize, i);
        leaves.push(c);
    }
    let root = tree.current_root();

    // Extract depth-20 siblings for leaf #7
    let mut level_nodes = leaves.clone();
    let mut siblings = [[Fp::ZERO; 4]; P2_TREE_DEPTH];
    let mut cur_idx = target_idx;
    for lvl in 0..P2_TREE_DEPTH {
        let sib_idx = cur_idx ^ 1;
        siblings[lvl] = if sib_idx < level_nodes.len() {
            level_nodes[sib_idx]
        } else {
            zeros[lvl]
        };
        let mut next = Vec::with_capacity((level_nodes.len() + 1) / 2);
        let mut j = 0;
        while j < level_nodes.len() {
            let left = level_nodes[j];
            let right = if j + 1 < level_nodes.len() {
                level_nodes[j + 1]
            } else {
                zeros[lvl]
            };
            next.push(poseidon2_compress::<HostSha256>(left, right));
            j += 2;
        }
        level_nodes = next;
        cur_idx >>= 1;
    }
    assert_eq!(level_nodes[0], root);

    let out1_amount = 4_000_000u64;
    let out1_pk = [Fp::new(11), Fp::new(12), Fp::new(13), Fp::new(14)];
    let out1_rho = [Fp::new(15), Fp::new(16)];
    let out2_amount = 2_450_000u64;
    let out2_pk = [Fp::new(21), Fp::new(22), Fp::new(23), Fp::new(24)];
    let out2_rho = [Fp::new(25), Fp::new(26)];
    let withdraw_amount = 3_500_000u64;
    let relayer_fee = 50_000u64;

    let pub_in = SpendPublicInputs {
        asset_id,
        merkle_root: root,
        nullifier: stark_nullifier::<HostSha256>(sk_seed, target_idx as u32),
        out1_commitment: stark_note_commitment::<HostSha256>(out1_amount, asset_id, out1_pk, out1_rho),
        out2_commitment: stark_note_commitment::<HostSha256>(out2_amount, asset_id, out2_pk, out2_rho),
        withdraw_amount,
        relayer_fee,
        spend_msg_hash: [0x7Eu8; 32],
    };
    let witness = SpendWitness {
        sk_seed,
        in_pk_hash: in_pk,
        in_rho,
        in_amount,
        leaf_index: target_idx as u32,
        merkle_siblings: siblings,
        out1_amount,
        out1_pk_hash: out1_pk,
        out1_rho,
        out2_amount,
        out2_pk_hash: out2_pk,
        out2_rho,
    };

    let t_prove = Instant::now();
    let proof = prove_spend_stark::<HostSha256>(&pub_in, &witness)
        .expect("valid depth-20 spend STARK must prove");
    let prove_ms = t_prove.elapsed().as_millis();

    let t_verify = Instant::now();
    let sha256_calls = verify_spend_stark::<HostSha256>(&pub_in, &proof)
        .expect("valid depth-20 spend STARK must verify");
    let verify_ms = t_verify.elapsed().as_millis();
    println!(
        "DEPTH-20 HASH-STARK VERIFIED! prove={}ms verify={}ms verifier_sha256_calls={}",
        prove_ms, verify_ms, sha256_calls
    );

    // Negative 1: tampered spend_msg_hash (malleated recipient / WOTS+ binding) MUST fail!
    let mut bad_pub = pub_in.clone();
    bad_pub.spend_msg_hash[0] ^= 0x01;
    assert!(verify_spend_stark::<HostSha256>(&bad_pub, &proof).is_err());

    // Negative 2: wrong Merkle root MUST fail!
    let mut bad_root = pub_in.clone();
    bad_root.merkle_root[0] = bad_root.merkle_root[0].add(Fp::ONE);
    assert!(verify_spend_stark::<HostSha256>(&bad_root, &proof).is_err());

    // Negative 3: tampered OOD trace evaluation MUST fail!
    let mut bad_proof = proof.clone();
    bad_proof.ood_trace_cur[0].c0 = bad_proof.ood_trace_cur[0].c0.add(Fp::ONE);
    assert!(verify_spend_stark::<HostSha256>(&pub_in, &bad_proof).is_err());

    // Negative 4: inflation witness (out1 + out2 + withdraw + fee != in_amount) MUST fail!
    let mut bad_w = witness.clone();
    bad_w.out1_amount += 1;
    assert_eq!(
        prove_spend_stark::<HostSha256>(&pub_in, &bad_w).unwrap_err(),
        StarkError::InvalidWitness
    );
}
