use pq_wots_ref::{
    compute_digits, compute_note_commitment, compute_nullifier, compute_spend_message_hash,
    hash_merkle_node, verify_merkle_path, verify_wots_chunk, verify_wots_full, wots_keygen,
    wots_pk_hash, wots_sign, zero_hashes, HostSha256, IncrementalMerkleTree, WotsError,
    WotsSignature, ROOT_HISTORY_SIZE, TREE_DEPTH, WOTS_CHAINS, WOTS_CHUNK_RANGES, WOTS_NUM_CHUNKS,
};

#[test]
fn wots_keygen_sign_verify_full_and_chunked() {
    let sk_seed = [0x11u8; 32];
    let pk_seed = [0x22u8; 32];
    let msg_hash = [0xA5u8; 32];

    let kp = wots_keygen::<HostSha256>(sk_seed, pk_seed);
    let sig = wots_sign::<HostSha256>(&sk_seed, &pk_seed, &msg_hash);

    // Full verify
    let total_hashes = verify_wots_full::<HostSha256>(&pk_seed, &msg_hash, &sig, &kp.pk_hash)
        .expect("valid WOTS+ signature must verify");
    // Expected average ~500 SHA-256 calls (~50K CUs total across 3 chunks)
    assert!(total_hashes > 100 && total_hashes <= (67 * 15 + 4) as u32);

    // 3-chunk incremental verify matching WotsVerificationBuffer flow
    let mut recovered = [[0u8; 32]; WOTS_CHAINS];
    let mut chunk_sum = 0u32;
    for chunk_idx in 0..WOTS_NUM_CHUNKS {
        let chunk = sig.chunk_slice(chunk_idx).unwrap();
        let (start, end) = WOTS_CHUNK_RANGES[chunk_idx];
        assert_eq!(chunk.len(), end - start);
        assert!(chunk.len() * 32 <= 736, "chunk payload must fit under Solana 1232B MTU");
        chunk_sum += verify_wots_chunk::<HostSha256>(
            &pk_seed,
            &msg_hash,
            chunk_idx,
            chunk,
            &mut recovered,
        )
        .unwrap();
    }
    assert_eq!(recovered, kp.pk_chains);
    let recomputed_pk_hash = wots_pk_hash::<HostSha256>(&pk_seed, &recovered);
    assert_eq!(recomputed_pk_hash, kp.pk_hash);
    assert_eq!(chunk_sum + 4, total_hashes);
}

#[test]
fn wots_rejects_tampered_message_signature_or_seed() {
    let sk_seed = [0x33u8; 32];
    let pk_seed = [0x44u8; 32];
    let msg_hash = [0x7Fu8; 32];

    let kp = wots_keygen::<HostSha256>(sk_seed, pk_seed);
    let sig = wots_sign::<HostSha256>(&sk_seed, &pk_seed, &msg_hash);

    // 1. Flip one bit in message hash (tests checksum soundness against forward forgery too)
    let mut bad_msg = msg_hash;
    bad_msg[0] ^= 0x01;
    assert_eq!(
        verify_wots_full::<HostSha256>(&pk_seed, &bad_msg, &sig, &kp.pk_hash),
        Err(WotsError::PublicKeyHashMismatch)
    );

    // 2. Tamper one byte in one signature chain
    let mut bad_sig = sig.clone();
    bad_sig.chains[42][7] ^= 0x80;
    assert_eq!(
        verify_wots_full::<HostSha256>(&pk_seed, &msg_hash, &bad_sig, &kp.pk_hash),
        Err(WotsError::PublicKeyHashMismatch)
    );

    // 3. Wrong pk_seed
    let mut bad_seed = pk_seed;
    bad_seed[31] ^= 0x01;
    assert_eq!(
        verify_wots_full::<HostSha256>(&bad_seed, &msg_hash, &sig, &kp.pk_hash),
        Err(WotsError::PublicKeyHashMismatch)
    );

    // 4. Serialization roundtrip
    let raw = sig.to_bytes();
    assert_eq!(WotsSignature::from_bytes(&raw), sig);
}

#[test]
fn wots_digits_and_checksum_bounds() {
    // All-zero message => max checksum = 64 * 15 = 960 = 0x3C0
    let d_zero = compute_digits(&[0u8; 32]);
    assert_eq!(&d_zero[64..67], &[0x3, 0xC, 0x0]);

    // All-0xFF message => min checksum = 0 = 0x000
    let d_max = compute_digits(&[0xFFu8; 32]);
    assert_eq!(&d_max[64..67], &[0x0, 0x0, 0x0]);
}

#[test]
fn incremental_merkle_tree_matches_naive_oracle_and_rolling_history() {
    let mut tree = IncrementalMerkleTree::new::<HostSha256>();
    let zeros = zero_hashes::<HostSha256>();
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    let mut all_roots: Vec<[u8; 32]> = vec![tree.current_root()];

    let mint = [0xABu8; 32];
    for i in 0..40u32 {
        let pk_hash = [i as u8; 32];
        let rho = [i.wrapping_mul(7) as u8; 32];
        let c = compute_note_commitment::<HostSha256>(1_000_000 * (i as u64 + 1), &mint, &pk_hash, &rho);
        let (idx, root) = tree.insert::<HostSha256>(c).unwrap();
        assert_eq!(idx, i);
        leaves.push(c);
        all_roots.push(root);

        // Build naive Merkle path for leaf `i` and verify against `root`
        let mut level_nodes = leaves.clone();
        let mut siblings = [[0u8; 32]; TREE_DEPTH];
        let mut cur_idx = i as usize;
        for lvl in 0..TREE_DEPTH {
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
                next.push(hash_merkle_node::<HostSha256>(&left, &right));
                j += 2;
            }
            level_nodes = next;
            cur_idx >>= 1;
        }
        assert_eq!(level_nodes[0], root);
        assert!(verify_merkle_path::<HostSha256>(&c, i, &siblings, &root));
    }

    // Rolling 32-root history: latest 32 roots are known, oldest evicted roots are not
    let total = all_roots.len();
    for r in &all_roots[total - ROOT_HISTORY_SIZE..] {
        assert!(tree.is_known_root(r));
    }
    assert!(!tree.is_known_root(&all_roots[0]));
}

#[test]
fn nullifier_and_spend_message_determinism() {
    let sk = [0x99u8; 32];
    let nf0 = compute_nullifier::<HostSha256>(&sk, 0);
    let nf1 = compute_nullifier::<HostSha256>(&sk, 1);
    assert_ne!(nf0, nf1);

    let m1 = compute_spend_message_hash::<HostSha256>(
        &[1u8; 32],
        &[2u8; 32],
        &nf0,
        &[3u8; 32],
        &[4u8; 32],
        &[5u8; 32],
        500_000,
        &[6u8; 32],
        &[7u8; 32],
        1_000,
        123_456,
    );
    let m2 = compute_spend_message_hash::<HostSha256>(
        &[1u8; 32],
        &[2u8; 32],
        &nf0,
        &[3u8; 32],
        &[4u8; 32],
        &[5u8; 32],
        500_001,
        &[6u8; 32],
        &[7u8; 32],
        1_000,
        123_456,
    );
    assert_ne!(m1, m2);
}
