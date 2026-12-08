//! Quantum-safe encrypted note delivery using **NIST FIPS 203 ML-KEM-768** + **HKDF-SHA256** +
//! **ChaCha20-Poly1305** AEAD.
//!
//! Replaces classical `X25519` HPKE from `lean-svm`'s `Examples/ShieldedPool.lean` so on-chain
//! encrypted notes are immune to "Harvest-Now, Decrypt-Later" quantum attacks.

#![cfg(feature = "std")]

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use fips203::{
    ml_kem_768::{self, CipherText, DecapsKey, EncapsKey},
    traits::{Decaps, Encaps, KeyGen, SerDes},
};
use hkdf::Hkdf;
use pq_wots_ref::{HostSha256, Sha256Backend};
use rand::RngCore;
use sha2::Sha256;

pub const ML_KEM_768_EK_BYTES: usize = 1184;
pub const ML_KEM_768_DK_BYTES: usize = 2400;
pub const ML_KEM_768_CT_BYTES: usize = 1088;
pub const NOTE_PLAINTEXT_BYTES: usize = 76; // amount(8) + leaf_idx(4) + rho(32) + pk_seed(32)
pub const NOTE_AEAD_BYTES: usize = NOTE_PLAINTEXT_BYTES + 16; // + 16B Poly1305 tag = 92 bytes
pub const SEALED_NOTE_BYTES: usize = ML_KEM_768_CT_BYTES + NOTE_AEAD_BYTES; // 1,180 bytes

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealError {
    InvalidEncapsKey,
    InvalidDecapsKey,
    InvalidCiphertext,
    EncapsFailed,
    DecapsFailed,
    AeadFailed,
    InvalidLength,
}

/// Recipient's post-quantum ML-KEM-768 viewing keypair (separate from WOTS+ spend seed).
#[derive(Clone)]
pub struct MlKemViewingKeypair {
    pub ek: [u8; ML_KEM_768_EK_BYTES],
    pub dk: [u8; ML_KEM_768_DK_BYTES],
}

impl MlKemViewingKeypair {
    /// Generate a fresh ML-KEM-768 viewing keypair using OS / CSPRNG randomness.
    pub fn generate() -> Result<Self, SealError> {
        let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(|_| SealError::InvalidEncapsKey)?;
        Ok(Self {
            ek: ek.into_bytes(),
            dk: dk.into_bytes(),
        })
    }

    /// Deterministically derive an ML-KEM-768 viewing keypair from 64 bytes of seed entropy
    /// (for reproducible wallet recovery and golden test vectors).
    pub fn from_seed(d: [u8; 32], z: [u8; 32]) -> Self {
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
        Self {
            ek: ek.into_bytes(),
            dk: dk.into_bytes(),
        }
    }
}

/// Plaintext payload sealed inside each quantum-safe encrypted note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotePlaintext {
    pub amount: u64,
    pub leaf_index: u32,
    pub rho: [u8; 32],
    pub pk_seed: [u8; 32],
}

impl NotePlaintext {
    pub fn to_bytes(&self) -> [u8; NOTE_PLAINTEXT_BYTES] {
        let mut out = [0u8; NOTE_PLAINTEXT_BYTES];
        out[0..8].copy_from_slice(&self.amount.to_le_bytes());
        out[8..12].copy_from_slice(&self.leaf_index.to_le_bytes());
        out[12..44].copy_from_slice(&self.rho);
        out[44..76].copy_from_slice(&self.pk_seed);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealError> {
        if bytes.len() != NOTE_PLAINTEXT_BYTES {
            return Err(SealError::InvalidLength);
        }
        let mut amt = [0u8; 8];
        let mut idx = [0u8; 4];
        let mut rho = [0u8; 32];
        let mut pk_seed = [0u8; 32];
        amt.copy_from_slice(&bytes[0..8]);
        idx.copy_from_slice(&bytes[8..12]);
        rho.copy_from_slice(&bytes[12..44]);
        pk_seed.copy_from_slice(&bytes[44..76]);
        Ok(Self {
            amount: u64::from_le_bytes(amt),
            leaf_index: u32::from_le_bytes(idx),
            rho,
            pk_seed,
        })
    }
}

/// Quantum-safe sealed note (`1,088B` ML-KEM-768 ciphertext + `92B` ChaCha20-Poly1305 ciphertext).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedNote {
    pub kem_ct: [u8; ML_KEM_768_CT_BYTES],
    pub aead_ct: [u8; NOTE_AEAD_BYTES],
}

impl SealedNote {
    pub fn to_bytes(&self) -> [u8; SEALED_NOTE_BYTES] {
        let mut out = [0u8; SEALED_NOTE_BYTES];
        out[..ML_KEM_768_CT_BYTES].copy_from_slice(&self.kem_ct);
        out[ML_KEM_768_CT_BYTES..].copy_from_slice(&self.aead_ct);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealError> {
        if bytes.len() != SEALED_NOTE_BYTES {
            return Err(SealError::InvalidLength);
        }
        let mut kem_ct = [0u8; ML_KEM_768_CT_BYTES];
        let mut aead_ct = [0u8; NOTE_AEAD_BYTES];
        kem_ct.copy_from_slice(&bytes[..ML_KEM_768_CT_BYTES]);
        aead_ct.copy_from_slice(&bytes[ML_KEM_768_CT_BYTES..]);
        Ok(Self { kem_ct, aead_ct })
    }
}

fn derive_aead_key_and_nonce(
    shared_secret: &[u8; 32],
    commitment: &[u8; 32],
    asset_mint: &[u8; 32],
) -> ([u8; 32], [u8; 12]) {
    let mut salt = [0u8; 42];
    salt[..10].copy_from_slice(b"PQ_SEAL_V1");
    salt[10..].copy_from_slice(commitment);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut okm = [0u8; 44];
    hk.expand(asset_mint, &mut okm)
        .expect("44-byte HKDF-SHA256 output is always valid");
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..44]);
    (key, nonce)
}

/// Seal a note plaintext to the recipient's ML-KEM-768 encapsulation key, bound via AAD to
/// `(commitment || asset_mint)`.
pub fn seal_note_with_seed(
    recipient_ek: &[u8; ML_KEM_768_EK_BYTES],
    commitment: &[u8; 32],
    asset_mint: &[u8; 32],
    plaintext: &NotePlaintext,
    encaps_seed: &[u8; 32],
) -> Result<SealedNote, SealError> {
    let ek = EncapsKey::try_from_bytes(*recipient_ek).map_err(|_| SealError::InvalidEncapsKey)?;
    let (ssk, ct) = ek.encaps_from_seed(encaps_seed);
    let ss_bytes = ssk.into_bytes();
    let (key, nonce_bytes) = derive_aead_key_and_nonce(&ss_bytes, commitment, asset_mint);

    let mut aad = [0u8; 64];
    aad[..32].copy_from_slice(commitment);
    aad[32..].copy_from_slice(asset_mint);

    let cipher = ChaCha20Poly1305::new(&key.into());
    let pt_bytes = plaintext.to_bytes();
    let encrypted = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &pt_bytes,
                aad: &aad,
            },
        )
        .map_err(|_| SealError::AeadFailed)?;

    let mut aead_ct = [0u8; NOTE_AEAD_BYTES];
    aead_ct.copy_from_slice(&encrypted);
    Ok(SealedNote {
        kem_ct: ct.into_bytes(),
        aead_ct,
    })
}

/// Seal a note plaintext using OS randomness.
pub fn seal_note(
    recipient_ek: &[u8; ML_KEM_768_EK_BYTES],
    commitment: &[u8; 32],
    asset_mint: &[u8; 32],
    plaintext: &NotePlaintext,
) -> Result<SealedNote, SealError> {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    seal_note_with_seed(recipient_ek, commitment, asset_mint, plaintext, &seed)
}

/// Open a quantum-safe sealed note with the recipient's ML-KEM-768 decapsulation key.
pub fn open_note(
    recipient_dk: &[u8; ML_KEM_768_DK_BYTES],
    commitment: &[u8; 32],
    asset_mint: &[u8; 32],
    sealed: &SealedNote,
) -> Result<NotePlaintext, SealError> {
    let dk = DecapsKey::try_from_bytes(*recipient_dk).map_err(|_| SealError::InvalidDecapsKey)?;
    let ct = CipherText::try_from_bytes(sealed.kem_ct).map_err(|_| SealError::InvalidCiphertext)?;
    let ssk = dk.try_decaps(&ct).map_err(|_| SealError::DecapsFailed)?;
    let ss_bytes = ssk.into_bytes();
    let (key, nonce_bytes) = derive_aead_key_and_nonce(&ss_bytes, commitment, asset_mint);

    let mut aad = [0u8; 64];
    aad[..32].copy_from_slice(commitment);
    aad[32..].copy_from_slice(asset_mint);

    let cipher = ChaCha20Poly1305::new(&key.into());
    let decrypted = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &sealed.aead_ct,
                aad: &aad,
            },
        )
        .map_err(|_| SealError::AeadFailed)?;

    NotePlaintext::from_bytes(&decrypted)
}

/// Bind the sealed output notes into a single 32-byte length-prefixed digest signed inside the WOTS+ spend hash.
pub fn sealed_notes_batch_hash(note1: &[u8], note2: &[u8]) -> [u8; 32] {
    let len1 = (note1.len() as u32).to_le_bytes();
    let len2 = (note2.len() as u32).to_le_bytes();
    HostSha256::hashv(&[b"PQ_SEALED_BATCH_V1", &len1, note1, &len2, note2])
}
