use pq_privacy_rings_program::{
    finalize_wots_spend_state, init_pool_state, migrate_classical_to_pq_state,
    shield_deposit_state, upload_wots_chunk_state, PqRingError,
    state::{PqPrivacyRingPool, SpentNullifier, WotsVerificationBuffer},
};
use pq_wots_ref::{
    compute_nullifier, compute_spend_message_hash, wots_keygen, wots_sign, zero_hashes,
    HostSha256, WOTS_NUM_CHUNKS,
};

#[test]
fn full_pinocchio_state_machine_deposit_chunked_wots_spend_and_replay_protection() {
    let mut pool = unsafe { core::mem::zeroed::<PqPrivacyRingPool>() };
    let mut wots_buf = unsafe { core::mem::zeroed::<WotsVerificationBuffer>() };
    let mut nf_acct = unsafe { core::mem::zeroed::<SpentNullifier>() };

    let authority = [1u8; 32];
    let mint = [2u8; 32];
    let vault = [3u8; 32];
    init_pool_state(&mut pool, authority, mint, vault, 255).unwrap();

    // 1. User generates WOTS+ one-time spend keypair and shields 10.00 USDC
    let sk_seed = [0x42u8; 32];
    let pk_seed = [0x24u8; 32];
    let kp = wots_keygen::<HostSha256>(sk_seed, pk_seed);
    let in_amount = 10_000_000u64;
    let in_rho = [0xAAu8; 32];

    let (leaf_idx, _comm, root) =
        shield_deposit_state(&mut pool, in_amount, kp.pk_hash, in_rho).unwrap();
    assert_eq!(leaf_idx, 0);
    assert_eq!(pool.total_shielded_balance, in_amount);

    // 2. Build spend message & sign with WOTS+
    let nf = compute_nullifier::<HostSha256>(&sk_seed, leaf_idx);
    let out1_pk = [0x51u8; 32];
    let out1_rho = [0x52u8; 32];
    let out2_pk = [0x61u8; 32];
    let out2_rho = [0x62u8; 32];
    let msg_hash = compute_spend_message_hash::<HostSha256>(
        &vault, &root, &nf, &out1_pk, &out2_pk, &[0x77u8; 32], 3_500_000, &[0x88u8; 32],
        &[0x99u8; 32], 50_000, 999_999,
    );
    let sig = wots_sign::<HostSha256>(&sk_seed, &pk_seed, &msg_hash);

    // 3. Upload & verify WOTS+ in 3 MTU-safe chunks
    let mut total_sha256 = 0u32;
    for chunk_idx in 0..WOTS_NUM_CHUNKS {
        let chunk = sig.chunk_slice(chunk_idx).unwrap();
        total_sha256 += upload_wots_chunk_state(
            &mut wots_buf,
            authority,
            pk_seed,
            msg_hash,
            kp.pk_hash,
            chunk_idx as u8,
            chunk,
        )
        .unwrap();
    }
    assert!(total_sha256 < 1005);

    // 4. Finalize spend: split 10.00 -> 4.00 note1 + 2.45 note2 + 3.50 withdraw + 0.05 relayer fee
    let siblings = zero_hashes::<HostSha256>(); // leaf 0 in single-leaf tree has all-zero siblings
    let c1 = pq_wots_ref::compute_note_commitment::<HostSha256>(4_000_000, &mint, &out1_pk, &out1_rho);
    let c2 = pq_wots_ref::compute_note_commitment::<HostSha256>(2_450_000, &mint, &out2_pk, &out2_rho);
    let new_root = finalize_wots_spend_state(
        &mut pool,
        &mut wots_buf,
        &mut nf_acct,
        root,
        nf,
        12345,
        in_amount,
        in_rho,
        leaf_idx,
        &siblings,
        4_000_000,
        c1,
        2_450_000,
        c2,
        3_500_000,
        50_000,
    )
    .unwrap();
    assert_ne!(new_root, root);
    assert_eq!(pool.total_shielded_balance, 6_450_000);
    assert_eq!(pool.next_leaf_index, 3); // 1 deposit + 2 split output notes
    assert_eq!(nf_acct.spent, 1);

    // 5. Replay attack on the spent nullifier MUST fail!
    let replay_err = finalize_wots_spend_state(
        &mut pool,
        &mut wots_buf,
        &mut nf_acct,
        root,
        nf,
        12346,
        in_amount,
        in_rho,
        leaf_idx,
        &siblings,
        4_000_000,
        c1,
        2_450_000,
        c2,
        3_500_000,
        50_000,
    );
    assert_eq!(replay_err, Err(PqRingError::NullifierAlreadySpent));

    // 6. Classical-to-PQ Migration Bridge atomically mints PQ note & burns classical nullifier
    let mut mig_nf = unsafe { core::mem::zeroed::<SpentNullifier>() };
    let (mig_idx, _mig_c, _mig_root) = migrate_classical_to_pq_state(
        &mut pool,
        &mut mig_nf,
        [0xFEu8; 32],
        5_000_000,
        [0xEDu8; 32],
        [0xDCu8; 32],
        12350,
    )
    .unwrap();
    assert_eq!(mig_idx, 3);
    assert_eq!(pool.total_shielded_balance, 11_450_000);
    assert_eq!(
        migrate_classical_to_pq_state(
            &mut pool,
            &mut mig_nf,
            [0xFEu8; 32],
            5_000_000,
            [0xEDu8; 32],
            [0xDCu8; 32],
            12351,
        ),
        Err(PqRingError::NullifierAlreadySpent)
    );
}

#[test]
fn end_to_end_unlinkable_stark_plus_wots_plus_mlkem_private_spend() {
    use pq_core::{
        fri::FRI_NUM_QUERIES,
        goldilocks::{bytes32_to_fp4, Fp, Fp2},
        p2_tree::{p2_zero_hashes, P2_TREE_DEPTH},
        poseidon2::poseidon2_compress,
        seal::{open_note, seal_note_with_seed, sealed_notes_batch_hash, MlKemViewingKeypair, NotePlaintext},
        spend_stark::{
            mint_to_asset_id, prove_spend_stark, stark_note_commitment, stark_nullifier,
            SpendPublicInputs, SpendWitness, LOG_LDE_LEN, STARK_FRI_LAYERS,
        },
    };
    use pq_privacy_rings_program::{
        finalize_stark_spend_state, upload_stark_header_chunk_state,
        upload_stark_query_chunk_state,
        state::StarkVerificationBuffer,
        wire::{
            encode_stark_header, encode_stark_query, STARK_HEADER_CHUNKS,
            STARK_HEADER_CHUNK_BYTES, STARK_QUERY_BYTES, STARK_QUERY_CHUNKS,
            STARK_QUERY_CHUNK_BYTES,
        },
    };

    let mut pool = Box::new(unsafe { core::mem::zeroed::<PqPrivacyRingPool>() });
    let mut wots_buf = Box::new(unsafe { core::mem::zeroed::<WotsVerificationBuffer>() });
    let mut stark_buf = Box::new(unsafe { core::mem::zeroed::<StarkVerificationBuffer>() });
    let mut nf_acct = unsafe { core::mem::zeroed::<SpentNullifier>() };

    let authority = [0x01u8; 32];
    let mint = [0xABu8; 32];
    let vault = [0x03u8; 32];
    init_pool_state(&mut pool, authority, mint, vault, 254).unwrap();

    // 1. Deposit 5 notes into the dual SHA-256 + Poseidon2 pool; we will unlinkably spend leaf #3!
    let target_idx = 3usize;
    let sk_seed_bytes = [0x42u8; 32];
    let pk_seed = [0x24u8; 32];
    let kp = wots_keygen::<HostSha256>(sk_seed_bytes, pk_seed);
    let in_amount = 10_000_000u64;
    let in_rho_bytes = [0xCCu8; 32];

    let asset_id = mint_to_asset_id::<HostSha256>(&mint);
    let mut p2_leaves = Vec::new();
    for i in 0..5usize {
        let (amt, pk, rho) = if i == target_idx {
            (in_amount, kp.pk_hash, in_rho_bytes)
        } else {
            (2_000_000 * (i as u64 + 1), [i as u8 + 10; 32], [i as u8 + 50; 32])
        };
        shield_deposit_state(&mut pool, amt, pk, rho).unwrap();
        let pk_fp4 = bytes32_to_fp4(&pk);
        let rho_fp4 = bytes32_to_fp4(&rho);
        p2_leaves.push(stark_note_commitment::<HostSha256>(
            amt,
            asset_id,
            pk_fp4,
            [rho_fp4[0], rho_fp4[1]],
        ));
    }
    let p2_root = pool.p2_roots[pool.p2_current_root_index as usize];

    // Extract Poseidon2 depth-20 Merkle siblings for hidden leaf #3
    let zeros = p2_zero_hashes::<HostSha256>();
    let mut level_nodes = p2_leaves;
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
    assert_eq!(level_nodes[0], p2_root);

    // 2. Seal recipient's output note with ML-KEM-768 (quantum-safe against Harvest-Now-Decrypt-Later!)
    let recip_view = MlKemViewingKeypair::from_seed([0x77u8; 32], [0x88u8; 32]);
    let out1_amount = 6_450_000u64;
    let out1_pk = [Fp::new(11), Fp::new(12), Fp::new(13), Fp::new(14)];
    let out1_rho = [Fp::new(15), Fp::new(16)];
    let out2_amount = 0u64;
    let out2_pk = [Fp::new(21), Fp::new(22), Fp::new(23), Fp::new(24)];
    let out2_rho = [Fp::new(25), Fp::new(26)];
    let withdraw_amount = 3_500_000u64;
    let relayer_fee = 50_000u64;

    let out1_comm = stark_note_commitment::<HostSha256>(out1_amount, asset_id, out1_pk, out1_rho);
    let out2_comm = stark_note_commitment::<HostSha256>(out2_amount, asset_id, out2_pk, out2_rho);
    let out1_bytes = pq_core::goldilocks::fp4_to_bytes32(&out1_comm);
    let out2_bytes = pq_core::goldilocks::fp4_to_bytes32(&out2_comm);
    let pt1 = NotePlaintext {
        amount: out1_amount,
        leaf_index: 5,
        rho: [0x15u8; 32],
        pk_seed: [0x16u8; 32],
    };
    let sealed1 = seal_note_with_seed(&recip_view.ek, &out1_bytes, &mint, &pt1, &[0x33u8; 32]).unwrap();
    let sealed_hash = sealed_notes_batch_hash(&sealed1.to_bytes(), &[]);

    let sk_seed_fp4 = bytes32_to_fp4(&sk_seed_bytes);
    let p2_nf = stark_nullifier::<HostSha256>(sk_seed_fp4, target_idx as u32);
    let nf_bytes = pq_core::goldilocks::fp4_to_bytes32(&p2_nf);
    let root_bytes = pq_core::goldilocks::fp4_to_bytes32(&p2_root);

    let spend_msg = compute_spend_message_hash::<HostSha256>(
        &vault,
        &root_bytes,
        &nf_bytes,
        &out1_bytes,
        &out2_bytes,
        &[0x99u8; 32],
        withdraw_amount,
        &sealed_hash,
        &[0x88u8; 32],
        relayer_fee,
        999_999,
    );

    // 3. Sign spend_msg with WOTS+ & generate pure hash-based Depth-20 STARK proof!
    let sig = wots_sign::<HostSha256>(&sk_seed_bytes, &pk_seed, &spend_msg);
    let pub_in = SpendPublicInputs {
        asset_id,
        merkle_root: p2_root,
        nullifier: p2_nf,
        out1_commitment: out1_comm,
        out2_commitment: out2_comm,
        withdraw_amount,
        relayer_fee,
        spend_msg_hash: spend_msg,
    };
    let in_rho_fp4 = bytes32_to_fp4(&in_rho_bytes);
    let witness = SpendWitness {
        sk_seed: sk_seed_fp4,
        in_pk_hash: bytes32_to_fp4(&kp.pk_hash),
        in_rho: [in_rho_fp4[0], in_rho_fp4[1]],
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
    let proof = prove_spend_stark::<HostSha256>(&pub_in, &witness).unwrap();

    // 4. On-chain TXs: Upload 3 WOTS+ chunks + InitStarkBuffer + 28 VerifyStarkQuery + FinalizeStarkPrivateSpend!
    for c in 0..WOTS_NUM_CHUNKS {
        upload_wots_chunk_state(
            &mut wots_buf,
            authority,
            pk_seed,
            spend_msg,
            kp.pk_hash,
            c as u8,
            sig.chunk_slice(c).unwrap(),
        )
        .unwrap();
    }

    let fri_roots: [[u8; 32]; STARK_FRI_LAYERS] = proof.fri.layer_roots.clone().try_into().unwrap();
    let header_bytes = encode_stark_header(
        &pub_in,
        &proof.trace_root,
        &proof.quotient_root,
        &proof.ood_trace_cur,
        &proof.ood_trace_next,
        &proof.ood_quotient,
        &fri_roots,
        proof.fri.final_value,
        proof.fri.pow_nonce,
    );
    // Upload STARK header in 2 MTU-safe chunks of 656 bytes each!
    for c in 0..STARK_HEADER_CHUNKS {
        let off = c * STARK_HEADER_CHUNK_BYTES;
        let verified_now = upload_stark_header_chunk_state(
            &pool,
            vault,
            &mut stark_buf,
            authority,
            c as u8,
            &header_bytes[off..off + STARK_HEADER_CHUNK_BYTES],
        )
        .unwrap();
        assert_eq!(verified_now, c == STARK_HEADER_CHUNKS - 1);
    }

    // Incomplete STARK MUST be rejected before all 28 queries are verified!
    assert_eq!(
        finalize_stark_spend_state(&mut pool, &mut wots_buf, &mut stark_buf, &mut nf_acct, 555),
        Err(PqRingError::StarkIncomplete)
    );

    let mut per_query_sha_calls = 0u32;
    for q in 0..FRI_NUM_QUERIES {
        let (trow, tpath) = &proof.trace_openings[q];
        let (qrow, qpath) = &proof.quotient_openings[q];
        let tsib: [[u8; 32]; LOG_LDE_LEN as usize] = tpath.clone().try_into().unwrap();
        let qsib: [[u8; 32]; LOG_LDE_LEN as usize] = qpath.clone().try_into().unwrap();
        let mut fpos = [Fp2::ZERO; STARK_FRI_LAYERS];
        let mut fneg = [Fp2::ZERO; STARK_FRI_LAYERS];
        let mut flat = [[0u8; 32]; 75];
        let mut off = 0usize;
        for layer in 0..STARK_FRI_LAYERS {
            fpos[layer] = proof.fri.queries[q][layer].f_pos;
            fneg[layer] = proof.fri.queries[q][layer].f_neg;
            for &s in &proof.fri.queries[q][layer].siblings {
                flat[off] = s;
                off += 1;
            }
        }
        assert_eq!(off, 75);
        let q_bytes = encode_stark_query(trow, &tsib, qrow, &qsib, &fpos, &fneg, &flat);
        // Upload query `q` in 5 MTU-safe chunks (<= 768 bytes each)!
        for c in 0..STARK_QUERY_CHUNKS {
            let co = c * STARK_QUERY_CHUNK_BYTES;
            let len = (STARK_QUERY_BYTES - co).min(STARK_QUERY_CHUNK_BYTES);
            let res = upload_stark_query_chunk_state(
                &mut stark_buf,
                authority,
                q as u8,
                c as u8,
                &q_bytes[co..co + len],
            )
            .unwrap();
            if c == STARK_QUERY_CHUNKS - 1 {
                per_query_sha_calls = res.expect("final chunk triggers on-chain FRI query verify");
            } else {
                assert!(res.is_none());
            }
        }
    }
    assert_eq!(per_query_sha_calls, 113); // Only 113 sol_sha256 calls per query (~18K CUs)!

    // 5. Finalize unlinkable private spend on-chain!
    let bal_before = pool.total_shielded_balance;
    let new_p2_root =
        finalize_stark_spend_state(&mut pool, &mut wots_buf, &mut stark_buf, &mut nf_acct, 555)
            .unwrap();
    assert_ne!(new_p2_root, p2_root);
    assert_eq!(pool.total_shielded_balance, bal_before - (withdraw_amount + relayer_fee));
    assert_eq!(nf_acct.spent, 1);

    // 6. Recipient decrypts the quantum-safe ML-KEM-768 sealed note!
    let opened = open_note(&recip_view.dk, &out1_bytes, &mint, &sealed1).unwrap();
    assert_eq!(opened, pt1);
}
