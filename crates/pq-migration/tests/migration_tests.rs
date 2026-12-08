use pq_core::seal::open_note;
use pq_migration::{
    compute_pokos_commitment, derive_migration_viewing_key, prepare_classical_to_pq_migration,
    verify_pokos_commitment, ClassicalNoteMigrationRequest,
};

#[test]
fn ed25519_pokos_and_classical_to_pq_migration_bundle() {
    let classical_seed = [0x13u8; 32];
    let recovery_pk_hash = [0x37u8; 32];
    let pokos = compute_pokos_commitment(&classical_seed, &recovery_pk_hash);
    assert!(verify_pokos_commitment(&classical_seed, &recovery_pk_hash, &pokos));

    let mut wrong_seed = classical_seed;
    wrong_seed[0] ^= 1;
    assert!(!verify_pokos_commitment(&wrong_seed, &recovery_pk_hash, &pokos));

    let view_kp = derive_migration_viewing_key([0x21u8; 32], [0x22u8; 32]);
    let req = ClassicalNoteMigrationRequest {
        classical_pool: [0x01u8; 32],
        classical_nullifier: [0x02u8; 32],
        pq_pool: [0x03u8; 32],
        asset_mint: [0x04u8; 32],
        amount: 25_000_000,
        target_leaf_index: 9,
    };
    let bundle = prepare_classical_to_pq_migration(
        &req,
        [0x55u8; 32],
        [0x66u8; 32],
        [0x77u8; 32],
        &view_kp.ek,
        &[0x88u8; 32],
    )
    .expect("migration bundle preparation must succeed");

    let opened = open_note(
        &view_kp.dk,
        &bundle.sha256_commitment,
        &req.asset_mint,
        &bundle.sealed_note,
    )
    .expect("migrated ML-KEM-768 note must decrypt cleanly");
    assert_eq!(opened.amount, req.amount);
    assert_eq!(opened.leaf_index, req.target_leaf_index);
    assert_eq!(opened.rho, bundle.new_rho);
}
