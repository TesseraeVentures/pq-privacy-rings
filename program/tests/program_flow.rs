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
        out1_pk,
        out1_rho,
        2_450_000,
        out2_pk,
        out2_rho,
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
        out1_pk,
        out1_rho,
        2_450_000,
        out2_pk,
        out2_rho,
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
