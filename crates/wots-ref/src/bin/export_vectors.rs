//! Exports deterministic cross-language golden test vectors for Rust <-> TypeScript <-> Lean 4 parity.

use pq_wots_ref::{
    compute_digits, compute_note_commitment, compute_nullifier, compute_spend_message_hash,
    verify_wots_full, wots_keygen, wots_sign, HostSha256, IncrementalMerkleTree,
};
use serde::Serialize;

#[derive(Serialize)]
struct WotsVector {
    sk_seed: String,
    pk_seed: String,
    msg_hash: String,
    digits: Vec<u8>,
    pk_hash: String,
    sig_chain_0: String,
    sig_chain_66: String,
    total_sha256_calls: u32,
}

#[derive(Serialize)]
struct TreeVector {
    mint: String,
    empty_root: String,
    commitment_0: String,
    root_after_0: String,
    commitment_1: String,
    root_after_1: String,
    nullifier_0: String,
    spend_msg_hash: String,
}

#[derive(Serialize)]
struct GoldenBundle {
    version: &'static str,
    wots: WotsVector,
    tree: TreeVector,
}

fn main() {
    let sk_seed = [0x11u8; 32];
    let pk_seed = [0x22u8; 32];
    let msg_hash = [0xA5u8; 32];
    let kp = wots_keygen::<HostSha256>(sk_seed, pk_seed);
    let sig = wots_sign::<HostSha256>(&sk_seed, &pk_seed, &msg_hash);
    let total_sha256_calls =
        verify_wots_full::<HostSha256>(&pk_seed, &msg_hash, &sig, &kp.pk_hash).unwrap();

    let mut tree = IncrementalMerkleTree::new::<HostSha256>();
    let empty_root = tree.current_root();
    let mint = [0xABu8; 32];
    let c0 = compute_note_commitment::<HostSha256>(10_000_000, &mint, &kp.pk_hash, &[0xCCu8; 32]);
    let (_, r0) = tree.insert::<HostSha256>(c0).unwrap();
    let c1 = compute_note_commitment::<HostSha256>(4_250_000, &mint, &[0xDDu8; 32], &[0xEEu8; 32]);
    let (_, r1) = tree.insert::<HostSha256>(c1).unwrap();
    let nf0 = compute_nullifier::<HostSha256>(&sk_seed, 0);
    let spend_msg = compute_spend_message_hash::<HostSha256>(
        &[1u8; 32], &r1, &nf0, &c0, &c1, &[5u8; 32], 500_000, &[6u8; 32], &[7u8; 32], 1_000, 42_000,
    );

    let bundle = GoldenBundle {
        version: "pq-privacy-rings-v1",
        wots: WotsVector {
            sk_seed: hex::encode(sk_seed),
            pk_seed: hex::encode(pk_seed),
            msg_hash: hex::encode(msg_hash),
            digits: compute_digits(&msg_hash).to_vec(),
            pk_hash: hex::encode(kp.pk_hash),
            sig_chain_0: hex::encode(sig.chains[0]),
            sig_chain_66: hex::encode(sig.chains[66]),
            total_sha256_calls,
        },
        tree: TreeVector {
            mint: hex::encode(mint),
            empty_root: hex::encode(empty_root),
            commitment_0: hex::encode(c0),
            root_after_0: hex::encode(r0),
            commitment_1: hex::encode(c1),
            root_after_1: hex::encode(r1),
            nullifier_0: hex::encode(nf0),
            spend_msg_hash: hex::encode(spend_msg),
        },
    };

    println!("{}", serde_json::to_string_pretty(&bundle).unwrap());
}
