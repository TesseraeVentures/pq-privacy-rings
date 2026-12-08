//! Classical-to-PQ Shielded Note Migration Bridge & `Ed25519-PoKoS` Seed Recovery (BSL 1.1).
//!
//! Bridges existing classical Privacy Rings users (such as `zKPI` / `lean-svm`'s `ShieldedPool`,
//! which use BN254 Groth16 + Ed25519 + X25519 HPKE) into hash-based `PqPrivacyRingPool` notes
//! protected by `WOTS+`, `ML-KEM-768` note sealing, and pure hash-based FRI-STARKs.

use pq_core::goldilocks::{bytes32_to_fp4, fp4_to_bytes32, Fp};
use pq_core::seal::{
    seal_note_with_seed, MlKemViewingKeypair, NotePlaintext, SealError, SealedNote,
    ML_KEM_768_EK_BYTES,
};
use pq_core::spend_stark::{mint_to_asset_id, stark_note_commitment};
use pq_wots_ref::{
    compute_note_commitment, hash::{ct_eq_32, DOMAIN_MIGRATE_MSG, DOMAIN_POKOS}, wots_keygen,
    HostSha256, Sha256Backend, WotsKeypair,
};

/// Compute an `Ed25519-PoKoS` (Proof of Knowledge of Seed) hash commitment:
/// `SHA256("PQ_POKOS_V1" || classical_ed25519_seed || recovery_pq_pk_hash)`.
///
/// If classical Ed25519 public keys become forgeable under Shor's algorithm, a user who never
/// leaked their underlying 32-byte seed can prove knowledge of `seed` under this hash commitment
/// to rotate authority to `recovery_pq_pk_hash`.
pub fn compute_pokos_commitment(
    classical_seed: &[u8; 32],
    recovery_pq_pk_hash: &[u8; 32],
) -> [u8; 32] {
    HostSha256::hashv(&[DOMAIN_POKOS, classical_seed, recovery_pq_pk_hash])
}

/// Verify an `Ed25519-PoKoS` seed recovery opening against a stored commitment.
pub fn verify_pokos_commitment(
    classical_seed: &[u8; 32],
    recovery_pq_pk_hash: &[u8; 32],
    expected_commitment: &[u8; 32],
) -> bool {
    let actual = compute_pokos_commitment(classical_seed, recovery_pq_pk_hash);
    ct_eq_32(&actual, expected_commitment)
}

/// Canonical migration digest binding classical nullifier burn to the newly minted PQ note.
pub fn compute_migration_digest(
    classical_pool: &[u8; 32],
    classical_nullifier: &[u8; 32],
    pq_pool: &[u8; 32],
    amount: u64,
    new_pq_commitment: &[u8; 32],
    new_p2_commitment: &[u8; 32],
) -> [u8; 32] {
    HostSha256::hashv(&[
        DOMAIN_MIGRATE_MSG,
        classical_pool,
        classical_nullifier,
        pq_pool,
        &amount.to_le_bytes(),
        new_pq_commitment,
        new_p2_commitment,
    ])
}

/// Reference to a classical BN254/Ed25519 shielded note being migrated to PQ Privacy Rings.
#[derive(Clone, Debug)]
pub struct ClassicalNoteMigrationRequest {
    pub classical_pool: [u8; 32],
    pub classical_nullifier: [u8; 32],
    pub pq_pool: [u8; 32],
    pub asset_mint: [u8; 32],
    pub amount: u64,
    pub target_leaf_index: u32,
}

/// Complete atomic classical-to-PQ migration bundle containing fresh WOTS+ keys, dual SHA-256 +
/// Poseidon2 PQ commitments, ML-KEM-768 sealed note, and binding migration digest.
#[derive(Clone)]
pub struct PqMigrationBundle {
    pub new_wots_keypair: WotsKeypair,
    pub new_rho: [u8; 32],
    pub sha256_commitment: [u8; 32],
    pub poseidon2_commitment: [Fp; 4],
    pub sealed_note: SealedNote,
    pub migration_digest: [u8; 32],
}

/// Prepare a deterministic classical-to-PQ migration bundle for a user migrating out of a
/// classical BN254/Ed25519 Privacy Ring (e.g. `zKPI`) into `PqPrivacyRingPool`.
pub fn prepare_classical_to_pq_migration(
    req: &ClassicalNoteMigrationRequest,
    new_wots_sk_seed: [u8; 32],
    new_wots_pk_seed: [u8; 32],
    new_rho: [u8; 32],
    recipient_mlkem_ek: &[u8; ML_KEM_768_EK_BYTES],
    encaps_seed: &[u8; 32],
) -> Result<PqMigrationBundle, SealError> {
    let new_wots_keypair = wots_keygen::<HostSha256>(new_wots_sk_seed, new_wots_pk_seed);
    let sha256_commitment = compute_note_commitment::<HostSha256>(
        req.amount,
        &req.asset_mint,
        &new_wots_keypair.pk_hash,
        &new_rho,
    );

    let asset_id = mint_to_asset_id::<HostSha256>(&req.asset_mint);
    let pk_fp4 = bytes32_to_fp4(&new_wots_keypair.pk_hash);
    let rho_fp4 = bytes32_to_fp4(&new_rho);
    let poseidon2_commitment = stark_note_commitment::<HostSha256>(
        req.amount,
        asset_id,
        pk_fp4,
        [rho_fp4[0], rho_fp4[1]],
    );
    let p2_bytes = fp4_to_bytes32(&poseidon2_commitment);

    let plaintext = NotePlaintext {
        amount: req.amount,
        leaf_index: req.target_leaf_index,
        rho: new_rho,
        pk_seed: new_wots_pk_seed,
    };
    let sealed_note = seal_note_with_seed(
        recipient_mlkem_ek,
        &sha256_commitment,
        &req.asset_mint,
        &plaintext,
        encaps_seed,
    )?;

    let migration_digest = compute_migration_digest(
        &req.classical_pool,
        &req.classical_nullifier,
        &req.pq_pool,
        req.amount,
        &sha256_commitment,
        &p2_bytes,
    );

    Ok(PqMigrationBundle {
        new_wots_keypair,
        new_rho,
        sha256_commitment,
        poseidon2_commitment,
        sealed_note,
        migration_digest,
    })
}

/// Convenience helper for wallets creating a fresh viewing keypair during migration.
pub fn derive_migration_viewing_key(seed_d: [u8; 32], seed_z: [u8; 32]) -> MlKemViewingKeypair {
    MlKemViewingKeypair::from_seed(seed_d, seed_z)
}
