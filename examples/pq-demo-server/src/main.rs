//! Interactive PQ Privacy Rings Playground Server (MIT OR Apache-2.0).
//!
//! Serves `ui/index.html` and runs 100% REAL post-quantum cryptography on every click:
//! - Winternitz WOTS+ (w=16, 67 SHA-256 chains, 3 MTU-safe chunks)
//! - NIST FIPS 203 ML-KEM-768 + HKDF-SHA256 + ChaCha20-Poly1305 encrypted note sealing
//! - Depth-20 Pure Hash-Based Goldilocks DEEP-ALI FRI-STARK prover + zero-copy Pinocchio verifier
//! - Classical-to-PQ Migration Bridge + Ed25519-PoKoS seed recovery

use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use pq_core::{
    fri::FRI_NUM_QUERIES,
    goldilocks::{bytes32_to_fp4, fp4_to_bytes32, Fp, Fp2},
    p2_tree::{p2_zero_hashes, P2_TREE_DEPTH},
    poseidon2::poseidon2_compress,
    seal::{
        open_note, seal_note_with_seed, sealed_notes_batch_hash, MlKemViewingKeypair,
        NotePlaintext, SEALED_NOTE_BYTES,
    },
    spend_stark::{
        mint_to_asset_id, prove_spend_stark, stark_note_commitment, stark_nullifier,
        SpendPublicInputs, SpendWitness, LOG_LDE_LEN, STARK_FRI_LAYERS,
    },
};
use pq_migration::{
    compute_pokos_commitment, prepare_classical_to_pq_migration, verify_pokos_commitment,
    ClassicalNoteMigrationRequest,
};
use pq_privacy_rings_program::{
    finalize_stark_spend_state, init_pool_state, migrate_classical_to_pq_state,
    shield_deposit_state, upload_stark_header_chunk_state, upload_stark_query_chunk_state,
    upload_wots_chunk_state,
    state::{PqPrivacyRingPool, SpentNullifier, StarkVerificationBuffer, WotsVerificationBuffer},
    wire::{
        encode_stark_header, encode_stark_query, STARK_HEADER_CHUNKS, STARK_HEADER_CHUNK_BYTES,
        STARK_QUERY_BYTES, STARK_QUERY_CHUNKS, STARK_QUERY_CHUNK_BYTES,
    },
};
use pq_wots_ref::{
    compute_spend_message_hash, wots_keygen, wots_sign, HostSha256, WotsKeypair, WOTS_NUM_CHUNKS,
};
use rand::RngCore;
use serde::Serialize;
use serde_json::json;

struct DemoState {
    pool: Box<PqPrivacyRingPool>,
    authority: [u8; 32],
    mint: [u8; 32],
    vault: [u8; 32],
    p2_leaves: Vec<[Fp; 4]>,
    nullifiers: HashMap<[u8; 32], SpentNullifier>,
    wots_kp: Option<WotsKeypair>,
    mlkem_kp: Option<MlKemViewingKeypair>,
    user_note: Option<UserNote>,
    last_wots_buf: Option<Box<WotsVerificationBuffer>>,
    last_stark_buf: Option<Box<StarkVerificationBuffer>>,
    last_nf_bytes: Option<[u8; 32]>,
}

#[allow(dead_code)]
struct UserNote {
    leaf_index: u32,
    amount: u64,
    rho: [u8; 32],
    sha256_commitment: [u8; 32],
    p2_commitment: [Fp; 4],
}

impl DemoState {
    fn new() -> Self {
        let mut pool = Box::new(unsafe { core::mem::zeroed::<PqPrivacyRingPool>() });
        let authority = [0x11u8; 32];
        let mint = [0xABu8; 32]; // Test USDC mint
        let vault = [0x33u8; 32];
        init_pool_state(&mut pool, authority, mint, vault, 254).unwrap();
        let asset_id = mint_to_asset_id::<HostSha256>(&mint);

        // Seed 4 decoy shielded deposits so the anonymity set is non-trivial right away
        let mut p2_leaves = Vec::new();
        for i in 0..4u32 {
            let amt = 2_500_000 * (i as u64 + 1);
            let pk = [(i as u8) + 0x20; 32];
            let rho = [(i as u8) + 0x60; 32];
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

        Self {
            pool,
            authority,
            mint,
            vault,
            p2_leaves,
            nullifiers: HashMap::new(),
            wots_kp: None,
            mlkem_kp: None,
            user_note: None,
            last_wots_buf: None,
            last_stark_buf: None,
            last_nf_bytes: None,
        }
    }

    fn p2_siblings_for(&self, target_idx: usize) -> [[Fp; 4]; P2_TREE_DEPTH] {
        let zeros = p2_zero_hashes::<HostSha256>();
        let mut level_nodes = self.p2_leaves.clone();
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
        siblings
    }
}

fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

fn send_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, X-Session-Id\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
}

fn send_json<T: Serialize>(stream: &mut TcpStream, status: &str, val: &T) {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    send_response(stream, status, "application/json; charset=utf-8", &body);
}

type SessionStore = Arc<Mutex<HashMap<String, Arc<Mutex<DemoState>>>>>;

fn get_or_create_session(sessions: &SessionStore, sid: &str) -> Arc<Mutex<DemoState>> {
    let mut map = sessions.lock().unwrap();
    if let Some(existing) = map.get(sid) {
        return Arc::clone(existing);
    }
    if map.len() >= 128 {
        map.clear();
    }
    let fresh = Arc::new(Mutex::new(DemoState::new()));
    map.insert(sid.to_string(), Arc::clone(&fresh));
    fresh
}

fn extract_session_id(req: &str) -> String {
    for line in req.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("x-session-id") {
                let trimmed = v.trim();
                if !trimmed.is_empty() && trimmed.len() <= 64 {
                    return trimmed.to_string();
                }
            }
        }
    }
    "default".to_string()
}

fn handle_request(mut stream: TcpStream, sessions: SessionStore, ui_dir: PathBuf) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let mut buf = [0u8; 8192];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    if method == "OPTIONS" {
        send_response(&mut stream, "204 No Content", "text/plain", b"");
        return;
    }

    let sid = extract_session_id(&req);
    let state = get_or_create_session(&sessions, &sid);

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => match fs::read(ui_dir.join("index.html")) {
            Ok(html) => send_response(&mut stream, "200 OK", "text/html; charset=utf-8", &html),
            Err(_) => send_response(&mut stream, "404 Not Found", "text/plain", b"ui/index.html not found"),
        },
        ("GET", "/assets/whether-logo.png") => {
            match fs::read(ui_dir.join("assets/whether-logo.png")) {
                Ok(png) => send_response(&mut stream, "200 OK", "image/png", &png),
                Err(_) => send_response(&mut stream, "404 Not Found", "text/plain", b"logo not found"),
            }
        }
        ("POST", "/api/reset") => {
            let mut map = sessions.lock().unwrap();
            map.insert(sid, Arc::new(Mutex::new(DemoState::new())));
            send_json(&mut stream, "200 OK", &json!({ "reset": true, "pool_balance_usdc": 25.0, "anonymity_set_notes": 4 }));
        }
        ("GET", "/api/state") => {
            let st = state.lock().unwrap();
            let p2_root = fp4_to_bytes32(&st.pool.p2_roots[st.pool.p2_current_root_index as usize]);
            let sha_root = st.pool.roots[st.pool.current_root_index as usize];
            send_json(
                &mut stream,
                "200 OK",
                &json!({
                    "pool_balance_usdc": (st.pool.total_shielded_balance as f64) / 1_000_000.0,
                    "anonymity_set_notes": st.p2_leaves.len(),
                    "sha256_root": hex::encode(sha_root),
                    "poseidon2_root": hex::encode(p2_root),
                    "spent_nullifiers": st.nullifiers.len(),
                    "has_keys": st.wots_kp.is_some(),
                    "has_note": st.user_note.is_some(),
                }),
            );
        }
        ("POST", "/api/keygen") => {
            let t0 = Instant::now();
            let sk_seed = rand32();
            let pk_seed = rand32();
            let wots_kp = wots_keygen::<HostSha256>(sk_seed, pk_seed);
            let wots_ms = t0.elapsed().as_micros() as f64 / 1000.0;

            let t1 = Instant::now();
            let mlkem_kp = MlKemViewingKeypair::from_seed(rand32(), rand32());
            let mlkem_ms = t1.elapsed().as_micros() as f64 / 1000.0;

            let pk_hash_hex = hex::encode(wots_kp.pk_hash);
            let pk_seed_hex = hex::encode(wots_kp.pk_seed);
            let ek_preview = hex::encode(&mlkem_kp.ek[..24]);

            let mut st = state.lock().unwrap();
            st.wots_kp = Some(wots_kp);
            st.mlkem_kp = Some(mlkem_kp);
            st.user_note = None;

            send_json(
                &mut stream,
                "200 OK",
                &json!({
                    "wots_pk_hash": pk_hash_hex,
                    "wots_pk_seed": pk_seed_hex,
                    "wots_chains": 67,
                    "wots_onchain_pk_bytes": 32,
                    "wots_keygen_ms": (wots_ms * 100.0).round() / 100.0,
                    "mlkem_ek_bytes": 1184,
                    "mlkem_dk_bytes": 2400,
                    "mlkem_ek_preview": format!("{ek_preview}..."),
                    "mlkem_keygen_ms": (mlkem_ms * 100.0).round() / 100.0,
                }),
            );
        }
        ("POST", "/api/deposit") => {
            let mut st = state.lock().unwrap();
            let Some(kp) = st.wots_kp.clone() else {
                send_json(&mut stream, "400 Bad Request", &json!({"error": "Generate WOTS+ & ML-KEM keys first"}));
                return;
            };
            let amount = 10_000_000u64; // 10.00 test USDC
            let rho = rand32();
            let t0 = Instant::now();
            let (leaf_idx, sha_comm, sha_root) =
                shield_deposit_state(&mut st.pool, amount, kp.pk_hash, rho).unwrap();
            let asset_id = mint_to_asset_id::<HostSha256>(&st.mint);
            let pk_fp4 = bytes32_to_fp4(&kp.pk_hash);
            let rho_fp4 = bytes32_to_fp4(&rho);
            let p2_comm =
                stark_note_commitment::<HostSha256>(amount, asset_id, pk_fp4, [rho_fp4[0], rho_fp4[1]]);
            st.p2_leaves.push(p2_comm);
            let p2_root = st.pool.p2_roots[st.pool.p2_current_root_index as usize];
            let deposit_us = t0.elapsed().as_micros();

            st.user_note = Some(UserNote {
                leaf_index: leaf_idx,
                amount,
                rho,
                sha256_commitment: sha_comm,
                p2_commitment: p2_comm,
            });

            send_json(
                &mut stream,
                "200 OK",
                &json!({
                    "leaf_index": leaf_idx,
                    "amount_usdc": 10.0,
                    "sha256_commitment": hex::encode(sha_comm),
                    "poseidon2_commitment": hex::encode(fp4_to_bytes32(&p2_comm)),
                    "sha256_root": hex::encode(sha_root),
                    "poseidon2_root": hex::encode(fp4_to_bytes32(&p2_root)),
                    "anonymity_set_notes": st.p2_leaves.len(),
                    "pool_balance_usdc": (st.pool.total_shielded_balance as f64) / 1_000_000.0,
                    "deposit_us": deposit_us,
                }),
            );
        }
        ("POST", "/api/spend") => {
            let mut st = state.lock().unwrap();
            let (Some(kp), Some(mlkem), Some(note)) = (
                st.wots_kp.clone(),
                st.mlkem_kp.clone(),
                st.user_note.as_ref().map(|n| (n.leaf_index, n.amount, n.rho)),
            ) else {
                send_json(&mut stream, "400 Bad Request", &json!({"error": "Shield a deposit note first"}));
                return;
            };
            let (target_idx, in_amount, in_rho) = note;
            let asset_id = mint_to_asset_id::<HostSha256>(&st.mint);
            let p2_root = st.pool.p2_roots[st.pool.p2_current_root_index as usize];
            let siblings = st.p2_siblings_for(target_idx as usize);

            // Split 10.00 -> 6.45 shielded change (ML-KEM sealed) + 3.50 withdrawal + 0.05 relayer fee
            let out1_amount = 6_450_000u64;
            let out2_amount = 0u64;
            let withdraw_amount = 3_500_000u64;
            let relayer_fee = 50_000u64;

            let out1_pk = bytes32_to_fp4(&rand32());
            let out1_rho_raw = rand32();
            let out1_rho_fp4 = bytes32_to_fp4(&out1_rho_raw);
            let out2_pk = [Fp::new(21), Fp::new(22), Fp::new(23), Fp::new(24)];
            let out2_rho = [Fp::new(25), Fp::new(26)];

            let out1_comm = stark_note_commitment::<HostSha256>(
                out1_amount,
                asset_id,
                out1_pk,
                [out1_rho_fp4[0], out1_rho_fp4[1]],
            );
            let out2_comm = stark_note_commitment::<HostSha256>(out2_amount, asset_id, out2_pk, out2_rho);
            let out1_bytes = fp4_to_bytes32(&out1_comm);
            let out2_bytes = fp4_to_bytes32(&out2_comm);

            // 1. ML-KEM-768 quantum-safe note sealing
            let t_seal = Instant::now();
            let pt1 = NotePlaintext {
                amount: out1_amount,
                leaf_index: st.p2_leaves.len() as u32,
                rho: out1_rho_raw,
                pk_seed: rand32(),
            };
            let sealed1 =
                seal_note_with_seed(&mlkem.ek, &out1_bytes, &st.mint, &pt1, &rand32()).unwrap();
            let sealed_raw = sealed1.to_bytes();
            let sealed_hash = sealed_notes_batch_hash(&sealed_raw, &[]);
            let mlkem_seal_us = t_seal.elapsed().as_micros();

            // 2. Compute nullifier & WOTS+ spend message hash
            let sk_seed_fp4 = bytes32_to_fp4(&kp.sk_seed);
            let p2_nf = stark_nullifier::<HostSha256>(sk_seed_fp4, target_idx);
            let nf_bytes = fp4_to_bytes32(&p2_nf);
            let root_bytes = fp4_to_bytes32(&p2_root);

            let spend_msg = compute_spend_message_hash::<HostSha256>(
                &st.vault,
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

            // 3. WOTS+ sign & 3-chunk Pinocchio verification
            let t_wots = Instant::now();
            let sig = wots_sign::<HostSha256>(&kp.sk_seed, &kp.pk_seed, &spend_msg);
            let mut wots_buf = Box::new(unsafe { core::mem::zeroed::<WotsVerificationBuffer>() });
            let mut wots_sha_calls = 4u32;
            for c in 0..WOTS_NUM_CHUNKS {
                wots_sha_calls += upload_wots_chunk_state(
                    &mut wots_buf,
                    st.authority,
                    kp.pk_seed,
                    spend_msg,
                    kp.pk_hash,
                    c as u8,
                    sig.chunk_slice(c).unwrap(),
                )
                .unwrap();
            }
            let wots_ms = t_wots.elapsed().as_micros() as f64 / 1000.0;

            // 4. Generate REAL Depth-20 Pure Hash-Based DEEP-ALI FRI-STARK proof
            let in_rho_fp4 = bytes32_to_fp4(&in_rho);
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
            let witness = SpendWitness {
                sk_seed: sk_seed_fp4,
                in_pk_hash: bytes32_to_fp4(&kp.pk_hash),
                in_rho: [in_rho_fp4[0], in_rho_fp4[1]],
                in_amount,
                leaf_index: target_idx,
                merkle_siblings: siblings,
                out1_amount,
                out1_pk_hash: out1_pk,
                out1_rho: [out1_rho_fp4[0], out1_rho_fp4[1]],
                out2_amount,
                out2_pk_hash: out2_pk,
                out2_rho,
            };
            let t_prove = Instant::now();
            let proof = prove_spend_stark::<HostSha256>(&pub_in, &witness).unwrap();
            let stark_prove_ms = t_prove.elapsed().as_millis();

            // 5. On-chain MTU-safe chunked STARK header (2x656B) + 28x5 query verification!
            let t_ver = Instant::now();
            let mut stark_buf = Box::new(unsafe { core::mem::zeroed::<StarkVerificationBuffer>() });
            let fri_roots: [[u8; 32]; STARK_FRI_LAYERS] =
                proof.fri.layer_roots.clone().try_into().unwrap();
            let hdr_bytes = encode_stark_header(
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
            for c in 0..STARK_HEADER_CHUNKS {
                let off = c * STARK_HEADER_CHUNK_BYTES;
                upload_stark_header_chunk_state(
                    &st.pool,
                    st.vault,
                    &mut stark_buf,
                    st.authority,
                    c as u8,
                    &hdr_bytes[off..off + STARK_HEADER_CHUNK_BYTES],
                )
                .unwrap();
            }
            let mut per_query_sha = 0u32;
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
                let q_bytes = encode_stark_query(trow, &tsib, qrow, &qsib, &fpos, &fneg, &flat);
                for c in 0..STARK_QUERY_CHUNKS {
                    let co = c * STARK_QUERY_CHUNK_BYTES;
                    let len = (STARK_QUERY_BYTES - co).min(STARK_QUERY_CHUNK_BYTES);
                    if let Some(calls) = upload_stark_query_chunk_state(
                        &mut stark_buf,
                        st.authority,
                        q as u8,
                        c as u8,
                        &q_bytes[co..co + len],
                    )
                    .unwrap()
                    {
                        per_query_sha = calls;
                    }
                }
            }

            let mut nf_acct = unsafe { core::mem::zeroed::<SpentNullifier>() };
            let new_p2_root = finalize_stark_spend_state(
                &mut st.pool,
                &mut wots_buf,
                &mut stark_buf,
                &mut nf_acct,
                312_045_890,
            )
            .unwrap();
            let stark_verify_ms = t_ver.elapsed().as_micros() as f64 / 1000.0;

            // Recipient opens ML-KEM-768 sealed change note
            let opened = open_note(&mlkem.dk, &out1_bytes, &st.mint, &sealed1).unwrap();
            assert_eq!(opened.amount, out1_amount);

            st.p2_leaves.push(out1_comm);
            st.p2_leaves.push(out2_comm);
            st.nullifiers.insert(nf_bytes, nf_acct);
            st.last_wots_buf = Some(wots_buf);
            st.last_stark_buf = Some(stark_buf);
            st.last_nf_bytes = Some(nf_bytes);

            send_json(
                &mut stream,
                "200 OK",
                &json!({
                    "status": "FINALIZED_ON_PINOCCHIO_ENGINE",
                    "nullifier": hex::encode(nf_bytes),
                    "new_poseidon2_root": hex::encode(fp4_to_bytes32(&new_p2_root)),
                    "trace_root": hex::encode(proof.trace_root),
                    "quotient_root": hex::encode(proof.quotient_root),
                    "sealed_note_bytes": SEALED_NOTE_BYTES,
                    "sealed_note_preview": format!("{}...", hex::encode(&sealed_raw[..20])),
                    "pool_balance_usdc": (st.pool.total_shielded_balance as f64) / 1_000_000.0,
                    "anonymity_set_notes": st.p2_leaves.len(),
                    "you_see": {
                        "spent_leaf_index": target_idx,
                        "input_amount_usdc": 10.0,
                        "shielded_change_usdc": 6.45,
                        "public_withdrawal_usdc": 3.50,
                        "relayer_fee_usdc": 0.05,
                        "mlkem_decrypted_change_usdc": (opened.amount as f64) / 1_000_000.0,
                        "wots_key_status": "BURNED (one-time key spent forever)"
                    },
                    "others_see": {
                        "spent_leaf_index": "HIDDEN (Depth-20 Hash-STARK)",
                        "input_amount_usdc": "HIDDEN (48-bit STARK range proof)",
                        "shielded_change_usdc": "SEALED (ML-KEM-768 + ChaCha20-Poly1305)",
                        "public_withdrawal_usdc": 3.50,
                        "relayer_fee_usdc": 0.05,
                        "nullifier": hex::encode(nf_bytes),
                        "elliptic_curves_used": 0
                    },
                    "benchmarks": {
                        "stark_prove_ms": stark_prove_ms,
                        "stark_verify_ms": (stark_verify_ms * 100.0).round() / 100.0,
                        "wots_verify_ms": (wots_ms * 100.0).round() / 100.0,
                        "wots_sha256_calls": wots_sha_calls,
                        "stark_queries_verified": FRI_NUM_QUERIES,
                        "stark_sha256_per_query": per_query_sha,
                        "mlkem_seal_us": mlkem_seal_us,
                        "max_chunk_bytes": STARK_QUERY_CHUNK_BYTES
                    }
                }),
            );
        }
        ("POST", "/api/replay-attack") => {
            let mut st = state.lock().unwrap();
            let (Some(nf_bytes), Some(mut wots_buf), Some(mut stark_buf)) = (
                st.last_nf_bytes,
                st.last_wots_buf.clone(),
                st.last_stark_buf.clone(),
            ) else {
                send_json(&mut stream, "400 Bad Request", &json!({"error": "Execute a private spend first"}));
                return;
            };
            // Reset finalized flag to simulate an attacker re-submitting a valid proof for the same burned nullifier!
            stark_buf.finalized = 0;
            let mut nf_acct = st.nullifiers[&nf_bytes];
            let err = finalize_stark_spend_state(
                &mut st.pool,
                &mut wots_buf,
                &mut stark_buf,
                &mut nf_acct,
                312_045_999,
            )
            .unwrap_err();
            send_json(
                &mut stream,
                "200 OK",
                &json!({
                    "attack": "Double-spend replay on burned nullifier",
                    "nullifier": hex::encode(nf_bytes),
                    "result": "REJECTED",
                    "program_error": format!("{err:?} (0x{:04X})", err as u32),
                    "lean4_theorem": "PqPrivacyRings.trace_nullifier_permanence"
                }),
            );
        }
        ("POST", "/api/migrate") => {
            let mut st = state.lock().unwrap();
            let Some(mlkem) = st.mlkem_kp.clone() else {
                send_json(&mut stream, "400 Bad Request", &json!({"error": "Generate keys first"}));
                return;
            };
            let classical_seed = rand32();
            let classical_nf = rand32();
            let amount = 5_000_000u64;
            let req = ClassicalNoteMigrationRequest {
                classical_pool: [0xC1u8; 32],
                classical_nullifier: classical_nf,
                pq_pool: st.vault,
                asset_mint: st.mint,
                amount,
                target_leaf_index: st.p2_leaves.len() as u32,
            };
            let bundle = prepare_classical_to_pq_migration(
                &req,
                rand32(),
                rand32(),
                rand32(),
                &mlkem.ek,
                &rand32(),
            )
            .unwrap();
            let pokos = compute_pokos_commitment(&classical_seed, &bundle.new_wots_keypair.pk_hash);
            let pokos_ok =
                verify_pokos_commitment(&classical_seed, &bundle.new_wots_keypair.pk_hash, &pokos);

            let mut mig_nf = unsafe { core::mem::zeroed::<SpentNullifier>() };
            let (leaf_idx, sha_c, _) = migrate_classical_to_pq_state(
                &mut st.pool,
                &mut mig_nf,
                classical_nf,
                amount,
                bundle.new_wots_keypair.pk_hash,
                bundle.new_rho,
                312_046_100,
            )
            .unwrap();
            st.p2_leaves.push(bundle.poseidon2_commitment);
            st.nullifiers.insert(classical_nf, mig_nf);

            send_json(
                &mut stream,
                "200 OK",
                &json!({
                    "migrated_amount_usdc": 5.0,
                    "new_leaf_index": leaf_idx,
                    "new_pq_pk_hash": hex::encode(bundle.new_wots_keypair.pk_hash),
                    "new_sha256_commitment": hex::encode(sha_c),
                    "pokos_commitment": hex::encode(pokos),
                    "pokos_verified": pokos_ok,
                    "pool_balance_usdc": (st.pool.total_shielded_balance as f64) / 1_000_000.0,
                    "anonymity_set_notes": st.p2_leaves.len(),
                }),
            );
        }
        ("GET", "/api/audit") => {
            let devnet_program_id = std::env::var("DEVNET_PROGRAM_ID")
                .unwrap_or_else(|_| "2boJY5UyShGKDAdSvpXnQCUVJWZHVaUXKZqySJwA1KLo".to_string());
            send_json(
                &mut stream,
                "200 OK",
                &json!({
                    "sbpf_binary_kb": 221,
                    "elliptic_curves": 0,
                    "trusted_setup": false,
                    "lean4_theorems": 13,
                    "lean4_sorry": 0,
                    "lean4_custom_axioms": 0,
                    "rust_tests_passing": 13,
                    "ts_sdk_tests_passing": 4,
                    "agave_svm_attacks_rejected": 7,
                    "devnet_program_id": devnet_program_id,
                    "devnet_finalize_tx": "2jGwEPYXUERBBbwBuUDrUwLnwXtXLzwytrSNsJ6hjBxH5fbLFMzNPsayga8swJS49XR4xwjF8PiBDoFRPQDxa6VZ",
                    "agave_benchmarks": [
                        { "tag": 0, "ix": "InitPool", "bytes": "2B", "cus": "3,380", "tx": "3XnUzCUb7wsZWdWQUJbKTsptYjVSAWTMNgptTmyC2rKXkGA2TEwudraQaJPGztRck9PJQ3mLogRGW78b9iU31g2M" },
                        { "tag": 1, "ix": "PqShieldDeposit", "bytes": "73B", "cus": "647,765", "tx": "3s7SzUi28bGVRSwewQ9KoDJUyrEofvMn9a4Ya7xQxDUmTrTrStfyauFzrSTHfuYdFXEiZYxpMpCULdGKKsgsKVo" },
                        { "tag": 2, "ix": "UploadWotsChunk ×3", "bytes": "834B / 802B / 802B", "cus": "99,018", "tx": "5StyrbSEcHZhBqLZqcoj3Py7rfkHWWTe2igWgcFsh6H8FGQFJb5EZxGFzhJnA21eqB22NoTv1D6dRkuJ8tX6DwZ1" },
                        { "tag": 3, "ix": "FinalizeWotsSpend", "bytes": "845B", "cus": "29,605", "tx": "2jGwEPYXUERBBbwBuUDrUwLnwXtXLzwytrSNsJ6hjBxH5fbLFMzNPsayga8swJS49XR4xwjF8PiBDoFRPQDxa6VZ" },
                        { "tag": 6, "ix": "UploadStarkHeader ×2", "bytes": "658B × 2", "cus": "418 / 388,339", "tx": null },
                        { "tag": 7, "ix": "UploadStarkQuery (28/28)", "bytes": "≤ 771B × 5", "cus": "228,100 avg", "tx": null },
                        { "tag": 8, "ix": "FinalizeStarkPrivateSpend", "bytes": "9B", "cus": "1,115,712", "tx": null },
                        { "tag": 4, "ix": "MigrateClassicalToPq", "bytes": "113B", "cus": "646,248", "tx": "NeAhBmsFwneL41iDCEqhAcFybDKR21poE69uuHwwBGga9aXMkVN3RQPSJgpLQxkdMY7hcNo394hJoMP1uUppUEg" },
                        { "tag": 5, "ix": "SetPqUpgradeAuthority", "bytes": "73B", "cus": "139", "tx": "12snjR1KYrBuDUdhdKqaP45GnHVBJvxEa5ZZqwyEXk59EKowpCm6qWSUj4wTbvEzWWBmqFVXQUPbaBQXX5dBDeX" }
                    ],
                    "agave_attacks": [
                        { "name": "Replay spent WOTS+ nullifier", "code": "0x6006 NullifierAlreadySpent" },
                        { "name": "Replay spent STARK nullifier", "code": "0x6006 NullifierAlreadySpent" },
                        { "name": "Finalize 2/3 incomplete WOTS+", "code": "0x6008 WotsIncomplete" },
                        { "name": "1-bit forged WOTS+ chain", "code": "0x6009 WotsPkHashMismatch" },
                        { "name": "1-bit forged STARK FRI query", "code": "0x600F StarkQueryInvalid" },
                        { "name": "Finalize 0/28 incomplete STARK", "code": "0x6010 StarkIncomplete" },
                        { "name": "Spoofed non-program-owned pool", "code": "0x600C Unauthorized" }
                    ],
                    "theorems": [
                        "value_conservation",
                        "note_split_conservation",
                        "no_double_spend",
                        "spend_burns_nullifier_forever",
                        "no_classical_bypass",
                        "spend_requires_complete_wots",
                        "wots_checksum_strictly_decreases",
                        "wots_checksum_fits_3_nibbles",
                        "migration_conservation",
                        "goldilocks_two64_eq_epsilon",
                        "stark_spend_value_conservation",
                        "stark_spend_complete_and_no_replay",
                        "trace_nullifier_permanence"
                    ]
                }),
            );
        }
        _ => send_response(&mut stream, "404 Not Found", "text/plain", b"Not Found"),
    }
}

fn main() {
    let port = std::env::var("PORT").unwrap_or_else(|_| "8790".to_string());
    let bind_host = std::env::var("BIND_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let addr = format!("{bind_host}:{port}");
    let ui_dir = std::env::var("UI_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../ui"));
    let sessions: SessionStore = Arc::new(Mutex::new(HashMap::new()));
    let listener = TcpListener::bind(&addr).expect("bind pq-demo-server");
    println!("PQ Privacy Rings interactive demo live at http://{addr} (ui={})", ui_dir.display());
    for stream in listener.incoming().flatten() {
        let sess = Arc::clone(&sessions);
        let ui = ui_dir.clone();
        std::thread::spawn(move || handle_request(stream, sess, ui));
    }
}
