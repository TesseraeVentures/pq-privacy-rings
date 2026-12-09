//! Real Agave SVM (LiteSVM) end-to-end sBPF execution, exact Compute Unit (CU) benchmark,
//! and adversarial attack suite for the compiled Pinocchio `pq_privacy_rings_program.so`.

use std::path::PathBuf;

use litesvm::LiteSVM;
use pq_core::{
    fri::FRI_NUM_QUERIES,
    goldilocks::{bytes32_to_fp4, fp4_to_bytes32, Fp, Fp2},
    p2_tree::{p2_zero_hashes, P2_TREE_DEPTH},
    poseidon2::poseidon2_compress,
    seal::{seal_note_with_seed, sealed_notes_batch_hash, MlKemViewingKeypair, NotePlaintext},
    spend_stark::{
        mint_to_asset_id, prove_spend_stark, stark_note_commitment, stark_nullifier,
        SpendPublicInputs, SpendStarkProof, SpendWitness, LOG_LDE_LEN, STARK_FRI_LAYERS,
    },
};
use pq_migration::compute_pokos_commitment;
use pq_privacy_rings_program::{
    state::{
        PqPrivacyRingPool, PqUpgradeAuthorityConfig, SpentNullifier, StarkVerificationBuffer,
        WotsVerificationBuffer,
    },
    wire::{
        encode_stark_header, encode_stark_query, STARK_HEADER_CHUNKS, STARK_HEADER_CHUNK_BYTES,
        STARK_QUERY_BYTES, STARK_QUERY_CHUNKS, STARK_QUERY_CHUNK_BYTES,
    },
    PqRingError,
};
use pq_wots_ref::{
    compute_note_commitment, compute_nullifier, compute_spend_message_hash, hash_merkle_node,
    wots_keygen, wots_sign, zero_hashes, HostSha256, TREE_DEPTH, WOTS_CHUNK_RANGES,
    WOTS_NUM_CHUNKS,
};
use solana_account::Account;
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{account_meta::AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_sdk_ids::system_program;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

fn alloc_program_account(svm: &mut LiteSVM, program_id: Address, size: usize, lamports: u64) -> Address {
    let addr = Keypair::new().pubkey();
    svm.set_account(
        addr,
        Account {
            lamports,
            data: vec![0u8; size],
            owner: program_id,
            executable: false,
            rent_epoch: 0,
        },
    )
    .expect("set_account");
    addr
}

fn send_ix(
    svm: &mut LiteSVM,
    payer: &Keypair,
    extra_signers: &[&Keypair],
    ix: Instruction,
    cu_limit: u32,
) -> Result<u64, TransactionError> {
    let bh = svm.latest_blockhash();
    let ixs = if cu_limit > 200_000 {
        vec![ComputeBudgetInstruction::set_compute_unit_limit(cu_limit), ix]
    } else {
        vec![ix]
    };
    let mut signers: Vec<&Keypair> = Vec::with_capacity(1 + extra_signers.len());
    signers.push(payer);
    for s in extra_signers {
        if s.pubkey() != payer.pubkey() {
            signers.push(*s);
        }
    }
    let msg = Message::new_with_blockhash(&ixs, Some(&payer.pubkey()), &bh);
    let tx = Transaction::new(&signers, msg, bh);
    match svm.send_transaction(tx) {
        Ok(meta) => Ok(meta.compute_units_consumed),
        Err(failed) => {
            if !matches!(failed.err, TransactionError::InstructionError(_, InstructionError::Custom(_))) {
                eprintln!("SVM logs: {:#?}", failed.meta.logs);
            }
            Err(failed.err)
        }
    }
}

fn assert_custom_err(res: Result<u64, TransactionError>, expected: PqRingError, label: &str) {
    match res {
        Err(TransactionError::InstructionError(_, InstructionError::Custom(code))) => {
            assert_eq!(
                code, expected as u32,
                "{label}: expected Custom(0x{:04x}) ({expected:?}), got Custom(0x{code:04x})",
                expected as u32
            );
            println!("  [PASS] {label:<48} -> rejected with Custom(0x{code:04x}) ({expected:?})");
        }
        other => panic!("{label}: expected Custom(0x{:04x}), got {other:?}", expected as u32),
    }
}

fn sha_siblings_for(leaves: &[[u8; 32]], target_idx: usize) -> [[u8; 32]; TREE_DEPTH] {
    let zeros = zero_hashes::<HostSha256>();
    let mut level_nodes = leaves.to_vec();
    let mut sibs = [[0u8; 32]; TREE_DEPTH];
    let mut idx = target_idx;
    for lvl in 0..TREE_DEPTH {
        let s = idx ^ 1;
        sibs[lvl] = if s < level_nodes.len() {
            level_nodes[s]
        } else {
            zeros[lvl]
        };
        let mut next = Vec::with_capacity((level_nodes.len() + 1) / 2);
        let mut j = 0;
        while j < level_nodes.len() {
            let l = level_nodes[j];
            let r = if j + 1 < level_nodes.len() {
                level_nodes[j + 1]
            } else {
                zeros[lvl]
            };
            next.push(hash_merkle_node::<HostSha256>(&l, &r));
            j += 2;
        }
        level_nodes = next;
        idx >>= 1;
    }
    sibs
}

fn p2_siblings_for(leaves: &[[Fp; 4]], target_idx: usize) -> [[Fp; 4]; P2_TREE_DEPTH] {
    let zeros = p2_zero_hashes::<HostSha256>();
    let mut level_nodes = leaves.to_vec();
    let mut sibs = [[Fp::ZERO; 4]; P2_TREE_DEPTH];
    let mut idx = target_idx;
    for lvl in 0..P2_TREE_DEPTH {
        let s = idx ^ 1;
        sibs[lvl] = if s < level_nodes.len() {
            level_nodes[s]
        } else {
            zeros[lvl]
        };
        let mut next = Vec::with_capacity((level_nodes.len() + 1) / 2);
        let mut j = 0;
        while j < level_nodes.len() {
            let l = level_nodes[j];
            let r = if j + 1 < level_nodes.len() {
                level_nodes[j + 1]
            } else {
                zeros[lvl]
            };
            next.push(poseidon2_compress::<HostSha256>(l, r));
            j += 2;
        }
        level_nodes = next;
        idx >>= 1;
    }
    sibs
}

fn encode_query_from_proof(proof: &SpendStarkProof, q: usize) -> [u8; STARK_QUERY_BYTES] {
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
    encode_stark_query(trow, &tsib, qrow, &qsib, &fpos, &fneg, &flat)
}

fn main() {
    let so_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/deploy/pq_privacy_rings_program.so");
    let so_bytes = std::fs::read(&so_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", so_path.display()));
    println!("Loaded Pinocchio sBPF binary: {} ({} bytes)", so_path.display(), so_bytes.len());

    let mut svm = LiteSVM::new();
    let program_id = Keypair::new().pubkey();
    svm.add_program(program_id, &so_bytes).expect("add_program");

    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).expect("airdrop");

    let mint = Keypair::new().pubkey();
    let vault = alloc_program_account(&mut svm, program_id, 0, 10_000_000); // rent-exempt buffer
    let pool = alloc_program_account(&mut svm, program_id, PqPrivacyRingPool::LEN, 50_000_000);
    let recipient = Keypair::new().pubkey();
    let relayer = Keypair::new().pubkey();
    svm.airdrop(&recipient, 1_000_000).expect("airdrop recipient");
    svm.airdrop(&relayer, 1_000_000).expect("airdrop relayer");

    // -------------------------------------------------------------------------
    // 1. Tag 0: InitPool
    // -------------------------------------------------------------------------
    let init_ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(pool, false),
            AccountMeta::new_readonly(payer.pubkey(), true),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(vault, false),
        ],
        data: vec![0u8, 254u8],
    };
    let cu_init = send_ix(&mut svm, &payer, &[], init_ix, 200_000).expect("InitPool");
    println!("[Tag 0] InitPool                      : {cu_init:>9} CUs (2B data)");

    // -------------------------------------------------------------------------
    // 2. Tag 1: PqShieldDeposit (real SOL lamport deposit CPI + dual Merkle trees!)
    // -------------------------------------------------------------------------
    let sk0 = [0x42u8; 32];
    let pk0 = [0x24u8; 32];
    let kp0 = wots_keygen::<HostSha256>(sk0, pk0);
    let rho0 = [0xAAu8; 32];
    let amt0: u64 = 10_000_000;

    let mut dep0_data = Vec::with_capacity(73);
    dep0_data.push(1u8);
    dep0_data.extend_from_slice(&amt0.to_le_bytes());
    dep0_data.extend_from_slice(&kp0.pk_hash);
    dep0_data.extend_from_slice(&rho0);

    let vault_before = svm.get_account(&vault).unwrap().lamports;
    let dep0_ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(pool, false),
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(system_program::ID, false),
        ],
        data: dep0_data,
    };
    let cu_deposit = send_ix(&mut svm, &payer, &[], dep0_ix, 1_400_000).expect("PqShieldDeposit");
    let vault_after = svm.get_account(&vault).unwrap().lamports;
    assert_eq!(vault_after - vault_before, amt0);
    println!("[Tag 1] PqShieldDeposit (SOL CPI+20d) : {cu_deposit:>9} CUs (73B data)");

    // Track local SHA-256 and Poseidon2 leaves for proofs
    let mint_bytes = mint.to_bytes();
    let asset_id = mint_to_asset_id::<HostSha256>(&mint_bytes);
    let mut sha_leaves = vec![compute_note_commitment::<HostSha256>(amt0, &mint_bytes, &kp0.pk_hash, &rho0)];
    let mut p2_leaves = vec![stark_note_commitment::<HostSha256>(
        amt0,
        asset_id,
        bytes32_to_fp4(&kp0.pk_hash),
        [bytes32_to_fp4(&rho0)[0], bytes32_to_fp4(&rho0)[1]],
    )];

    // Deposit a second note (for the full unlinkable STARK private spend below)
    let sk1 = [0x71u8; 32];
    let pk1 = [0x72u8; 32];
    let kp1 = wots_keygen::<HostSha256>(sk1, pk1);
    let rho1 = [0xBBu8; 32];
    let amt1: u64 = 12_000_000;
    let mut dep1_data = Vec::with_capacity(73);
    dep1_data.push(1u8);
    dep1_data.extend_from_slice(&amt1.to_le_bytes());
    dep1_data.extend_from_slice(&kp1.pk_hash);
    dep1_data.extend_from_slice(&rho1);
    let dep1_ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(pool, false),
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(system_program::ID, false),
        ],
        data: dep1_data,
    };
    let cu_deposit2 = send_ix(&mut svm, &payer, &[], dep1_ix, 1_400_000).expect("PqShieldDeposit #2");
    println!("[Tag 1] PqShieldDeposit #2 (leaf #1)  : {cu_deposit2:>9} CUs (73B data)");
    sha_leaves.push(compute_note_commitment::<HostSha256>(amt1, &mint_bytes, &kp1.pk_hash, &rho1));
    p2_leaves.push(stark_note_commitment::<HostSha256>(
        amt1,
        asset_id,
        bytes32_to_fp4(&kp1.pk_hash),
        [bytes32_to_fp4(&rho1)[0], bytes32_to_fp4(&rho1)[1]],
    ));

    // Read current roots from on-chain pool account
    let pool_raw = svm.get_account(&pool).unwrap().data;
    let pool_state = unsafe { &*(pool_raw.as_ptr() as *const PqPrivacyRingPool) };
    let cur_sha_root = pool_state.roots[pool_state.current_root_index as usize];
    let cur_p2_root = pool_state.p2_roots[pool_state.p2_current_root_index as usize];

    // -------------------------------------------------------------------------
    // 3. Tag 2: UploadWotsChunk (3 MTU-safe txs) + Tag 3: FinalizeWotsSpend
    // -------------------------------------------------------------------------
    let wots_buf0 = alloc_program_account(&mut svm, program_id, WotsVerificationBuffer::LEN, 20_000_000);
    let nf_acct0 = alloc_program_account(&mut svm, program_id, SpentNullifier::LEN, 2_000_000);

    let nf0 = compute_nullifier::<HostSha256>(&sk0, 0);
    let out1_pk = [0x51u8; 32];
    let out1_rho = [0x52u8; 32];
    let out2_pk = [0x61u8; 32];
    let out2_rho = [0x62u8; 32];
    let msg0 = compute_spend_message_hash::<HostSha256>(
        &pool.to_bytes(),
        &cur_sha_root,
        &nf0,
        &out1_pk,
        &out2_pk,
        &recipient.to_bytes(),
        3_500_000,
        &[0x88u8; 32],
        &relayer.to_bytes(),
        50_000,
        999_999,
    );
    let sig0 = wots_sign::<HostSha256>(&sk0, &pk0, &msg0);

    let mut cu_wots_chunks = [0u64; 3];
    for c in 0..WOTS_NUM_CHUNKS {
        let slice = sig0.chunk_slice(c).unwrap();
        let mut data = Vec::with_capacity(98 + slice.len() * 32);
        data.push(2u8);
        data.push(c as u8);
        data.extend_from_slice(&pk0);
        data.extend_from_slice(&msg0);
        data.extend_from_slice(&kp0.pk_hash);
        for ch in slice {
            data.extend_from_slice(ch);
        }
        let ix = Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new(wots_buf0, false),
                AccountMeta::new_readonly(payer.pubkey(), true),
            ],
            data,
        };
        cu_wots_chunks[c] = send_ix(&mut svm, &payer, &[], ix, 400_000).expect("UploadWotsChunk");
        let (s, e) = WOTS_CHUNK_RANGES[c];
        println!(
            "[Tag 2] UploadWotsChunk #{c} ({} chains): {:>9} CUs ({}B data)",
            e - s,
            cu_wots_chunks[c],
            98 + (e - s) * 32
        );
    }

    let sibs0 = sha_siblings_for(&sha_leaves, 0);
    let c1_0 = compute_note_commitment::<HostSha256>(4_000_000, &mint_bytes, &out1_pk, &out1_rho);
    let c2_0 = compute_note_commitment::<HostSha256>(2_450_000, &mint_bytes, &out2_pk, &out2_rho);
    let mut fin0_data = Vec::with_capacity(845);
    fin0_data.push(3u8);
    fin0_data.extend_from_slice(&cur_sha_root);
    fin0_data.extend_from_slice(&nf0);
    fin0_data.extend_from_slice(&amt0.to_le_bytes());
    fin0_data.extend_from_slice(&rho0);
    fin0_data.extend_from_slice(&0u32.to_le_bytes());
    for s in &sibs0 {
        fin0_data.extend_from_slice(s);
    }
    fin0_data.extend_from_slice(&4_000_000u64.to_le_bytes());
    fin0_data.extend_from_slice(&c1_0);
    fin0_data.extend_from_slice(&2_450_000u64.to_le_bytes());
    fin0_data.extend_from_slice(&c2_0);
    fin0_data.extend_from_slice(&3_500_000u64.to_le_bytes());
    fin0_data.extend_from_slice(&50_000u64.to_le_bytes());

    let recip_before = svm.get_account(&recipient).unwrap().lamports;
    let relayer_before = svm.get_account(&relayer).unwrap().lamports;
    let fin0_ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(pool, false),
            AccountMeta::new(wots_buf0, false),
            AccountMeta::new(nf_acct0, false),
            AccountMeta::new(vault, false),
            AccountMeta::new(recipient, false),
            AccountMeta::new(relayer, false),
        ],
        data: fin0_data.clone(),
    };
    let cu_fin_wots = send_ix(&mut svm, &payer, &[], fin0_ix, 400_000).expect("FinalizeWotsSpend");
    assert_eq!(svm.get_account(&recipient).unwrap().lamports - recip_before, 3_500_000);
    assert_eq!(svm.get_account(&relayer).unwrap().lamports - relayer_before, 50_000);
    println!(
        "[Tag 3] FinalizeWotsSpend (SOL payout): {cu_fin_wots:>9} CUs ({}B data) | Total WOTS+ spend = {} CUs",
        fin0_data.len(),
        cu_wots_chunks.iter().sum::<u64>() + cu_fin_wots
    );

    // -------------------------------------------------------------------------
    // 4. Tag 6 + Tag 7 + Tag 8: FULL 28/28 Depth-20 Pure Hash-Based FRI-STARK Spend!
    // -------------------------------------------------------------------------
    let p2_sibs1 = p2_siblings_for(&p2_leaves, 1);
    let in1_pk_fp4 = bytes32_to_fp4(&kp1.pk_hash);
    let in1_rho_fp4 = bytes32_to_fp4(&rho1);
    let in1_sk_fp4 = bytes32_to_fp4(&sk1);
    let nf1_fp4 = stark_nullifier::<HostSha256>(in1_sk_fp4, 1);
    let nf1_bytes = fp4_to_bytes32(&nf1_fp4);

    let out1_p2_pk = bytes32_to_fp4(&[0x91u8; 32]);
    let out1_p2_rho = [Fp::new(111), Fp::new(222)];
    let out2_p2_pk = bytes32_to_fp4(&[0x92u8; 32]);
    let out2_p2_rho = [Fp::new(333), Fp::new(444)];
    let out1_comm = stark_note_commitment::<HostSha256>(6_000_000, asset_id, out1_p2_pk, out1_p2_rho);
    let out2_comm = stark_note_commitment::<HostSha256>(2_950_000, asset_id, out2_p2_pk, out2_p2_rho);

    // NIST FIPS 203 ML-KEM-768 note sealing bound into spend_msg_hash!
    let mlkem = MlKemViewingKeypair::from_seed([0xD1u8; 32], [0xD2u8; 32]);
    let sealed1 = seal_note_with_seed(
        &mlkem.ek,
        &pool.to_bytes(),
        &fp4_to_bytes32(&out1_comm),
        &NotePlaintext {
            amount: 6_000_000,
            pk_seed: [0x91u8; 32],
            rho: [0x93u8; 32],
            leaf_index: 2,
        },
        &[0xE1u8; 32],
    )
    .expect("ML-KEM seal");
    let sealed_hash = sealed_notes_batch_hash(&sealed1.to_bytes(), &[]);

    let stark_msg_hash = compute_spend_message_hash::<HostSha256>(
        &pool.to_bytes(),
        &fp4_to_bytes32(&cur_p2_root),
        &nf1_bytes,
        &fp4_to_bytes32(&out1_comm),
        &fp4_to_bytes32(&out2_comm),
        &recipient.to_bytes(),
        3_000_000,
        &sealed_hash,
        &relayer.to_bytes(),
        50_000,
        999_999,
    );

    let pub_in = SpendPublicInputs {
        asset_id,
        merkle_root: cur_p2_root,
        nullifier: nf1_fp4,
        out1_commitment: out1_comm,
        out2_commitment: out2_comm,
        withdraw_amount: 3_000_000,
        relayer_fee: 50_000,
        spend_msg_hash: stark_msg_hash,
    };
    let witness = SpendWitness {
        in_amount: amt1,
        in_pk_hash: in1_pk_fp4,
        in_rho: [in1_rho_fp4[0], in1_rho_fp4[1]],
        sk_seed: in1_sk_fp4,
        leaf_index: 1,
        merkle_siblings: p2_sibs1,
        out1_amount: 6_000_000,
        out1_pk_hash: out1_p2_pk,
        out1_rho: out1_p2_rho,
        out2_amount: 2_950_000,
        out2_pk_hash: out2_p2_pk,
        out2_rho: out2_p2_rho,
    };

    let t_prove = std::time::Instant::now();
    let proof = prove_spend_stark::<HostSha256>(&pub_in, &witness).expect("prove_spend_stark");
    println!("[Host ] Depth-20 FRI-STARK proved in  : {:>6.1} ms", t_prove.elapsed().as_secs_f64() * 1000.0);

    let stark_buf = alloc_program_account(&mut svm, program_id, StarkVerificationBuffer::LEN, 80_000_000);
    let wots_buf1 = alloc_program_account(&mut svm, program_id, WotsVerificationBuffer::LEN, 20_000_000);
    let nf_acct1 = alloc_program_account(&mut svm, program_id, SpentNullifier::LEN, 2_000_000);

    // Upload STARK header in 2 MTU-safe chunks (656B each)
    let fri_roots: [[u8; 32]; STARK_FRI_LAYERS] = proof.fri.layer_roots.clone().try_into().unwrap();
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
    let mut cu_hdr = [0u64; 2];
    for c in 0..STARK_HEADER_CHUNKS {
        let mut data = Vec::with_capacity(2 + STARK_HEADER_CHUNK_BYTES);
        data.push(6u8);
        data.push(c as u8);
        data.extend_from_slice(&hdr_bytes[c * STARK_HEADER_CHUNK_BYTES..(c + 1) * STARK_HEADER_CHUNK_BYTES]);
        let ix = Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new_readonly(pool, false),
                AccountMeta::new(stark_buf, false),
                AccountMeta::new_readonly(payer.pubkey(), true),
            ],
            data,
        };
        cu_hdr[c] = send_ix(&mut svm, &payer, &[], ix, 1_400_000).expect("UploadStarkHeaderChunk");
        println!("[Tag 6] UploadStarkHeaderChunk #{c}     : {:>9} CUs (658B data)", cu_hdr[c]);
    }

    // Upload & verify ALL 28 FRI-STARK queries on the real Agave sBPF VM!
    let mut cu_stage_sum = 0u64;
    let mut cu_stage_cnt = 0u64;
    let mut cu_verify_min = u64::MAX;
    let mut cu_verify_max = 0u64;
    let mut cu_verify_sum = 0u64;

    for q in 0..FRI_NUM_QUERIES {
        let q_bytes = encode_query_from_proof(&proof, q);
        for c in 0..STARK_QUERY_CHUNKS {
            let start = c * STARK_QUERY_CHUNK_BYTES;
            let end = (start + STARK_QUERY_CHUNK_BYTES).min(STARK_QUERY_BYTES);
            let mut data = Vec::with_capacity(3 + (end - start));
            data.push(7u8);
            data.push(q as u8);
            data.push(c as u8);
            data.extend_from_slice(&q_bytes[start..end]);
            let ix = Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::new(stark_buf, false),
                    AccountMeta::new_readonly(payer.pubkey(), true),
                ],
                data,
            };
            let cu = send_ix(&mut svm, &payer, &[], ix, 1_400_000)
                .unwrap_or_else(|e| panic!("UploadStarkQueryChunk q={q} c={c} failed: {e:?}"));
            if c < STARK_QUERY_CHUNKS - 1 {
                cu_stage_sum += cu;
                cu_stage_cnt += 1;
            } else {
                cu_verify_min = cu_verify_min.min(cu);
                cu_verify_max = cu_verify_max.max(cu);
                cu_verify_sum += cu;
            }
        }
    }
    println!(
        "[Tag 7] UploadStarkQueryChunk (0..3)  : {:>9} CUs avg staging (<=771B data)",
        cu_stage_sum / cu_stage_cnt
    );
    println!(
        "[Tag 7] UploadStarkQueryChunk (4/ver) : {:>9} CUs avg (min {cu_verify_min}, max {cu_verify_max}) across 28/28 FRI queries!",
        cu_verify_sum / (FRI_NUM_QUERIES as u64)
    );

    // Upload WOTS+ authorization for the STARK spend
    let sig1 = wots_sign::<HostSha256>(&sk1, &pk1, &stark_msg_hash);
    for c in 0..WOTS_NUM_CHUNKS {
        let slice = sig1.chunk_slice(c).unwrap();
        let mut data = Vec::with_capacity(98 + slice.len() * 32);
        data.push(2u8);
        data.push(c as u8);
        data.extend_from_slice(&pk1);
        data.extend_from_slice(&stark_msg_hash);
        data.extend_from_slice(&kp1.pk_hash);
        for ch in slice {
            data.extend_from_slice(ch);
        }
        let ix = Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new(wots_buf1, false),
                AccountMeta::new_readonly(payer.pubkey(), true),
            ],
            data,
        };
        send_ix(&mut svm, &payer, &[], ix, 400_000).expect("UploadWotsChunk for STARK");
    }

    // FinalizeStarkPrivateSpend (Tag 8) with real vault SOL payout!
    let mut fin1_data = Vec::with_capacity(9);
    fin1_data.push(8u8);
    fin1_data.extend_from_slice(&312_050_200u64.to_le_bytes());
    let recip_before2 = svm.get_account(&recipient).unwrap().lamports;
    let relayer_before2 = svm.get_account(&relayer).unwrap().lamports;
    let fin1_ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(pool, false),
            AccountMeta::new(wots_buf1, false),
            AccountMeta::new(stark_buf, false),
            AccountMeta::new(nf_acct1, false),
            AccountMeta::new(vault, false),
            AccountMeta::new(recipient, false),
            AccountMeta::new(relayer, false),
        ],
        data: fin1_data.clone(),
    };
    let cu_fin_stark = send_ix(&mut svm, &payer, &[], fin1_ix, 1_400_000).expect("FinalizeStarkPrivateSpend");
    assert_eq!(svm.get_account(&recipient).unwrap().lamports - recip_before2, 3_000_000);
    assert_eq!(svm.get_account(&relayer).unwrap().lamports - relayer_before2, 50_000);
    println!("[Tag 8] FinalizeStarkPrivateSpend     : {cu_fin_stark:>9} CUs (9B data, 0 leaf index revealed!)");

    // -------------------------------------------------------------------------
    // 5. Tag 4: MigrateClassicalToPq + Tag 5: SetPqUpgradeAuthority
    // -------------------------------------------------------------------------
    let mig_nf_acct = alloc_program_account(&mut svm, program_id, SpentNullifier::LEN, 2_000_000);
    let mig_kp = wots_keygen::<HostSha256>([0xA1u8; 32], [0xA2u8; 32]);
    let mut mig_data = Vec::with_capacity(113);
    mig_data.push(4u8);
    mig_data.extend_from_slice(&[0xFEu8; 32]);
    mig_data.extend_from_slice(&5_000_000u64.to_le_bytes());
    mig_data.extend_from_slice(&mig_kp.pk_hash);
    mig_data.extend_from_slice(&[0xA3u8; 32]);
    mig_data.extend_from_slice(&312_050_300u64.to_le_bytes());
    let mig_ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(pool, false),
            AccountMeta::new(mig_nf_acct, false),
            AccountMeta::new_readonly(payer.pubkey(), true),
        ],
        data: mig_data,
    };
    let cu_mig = send_ix(&mut svm, &payer, &[], mig_ix, 1_400_000).expect("MigrateClassicalToPq");
    println!("[Tag 4] MigrateClassicalToPq          : {cu_mig:>9} CUs (113B data)");

    let upg_cfg = alloc_program_account(&mut svm, program_id, PqUpgradeAuthorityConfig::LEN, 2_000_000);
    let pokos = compute_pokos_commitment(&[0xC1u8; 32], &mig_kp.pk_hash);
    let mut upg_data = Vec::with_capacity(73);
    upg_data.push(5u8);
    upg_data.extend_from_slice(&[0x55u8; 32]);
    upg_data.extend_from_slice(&432_000u64.to_le_bytes());
    upg_data.extend_from_slice(&pokos);
    let upg_ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(upg_cfg, false),
            AccountMeta::new_readonly(payer.pubkey(), true),
        ],
        data: upg_data,
    };
    let cu_upg = send_ix(&mut svm, &payer, &[], upg_ix, 200_000).expect("SetPqUpgradeAuthority");
    println!("[Tag 5] SetPqUpgradeAuthority (PoKoS) : {cu_upg:>9} CUs (73B data)");

    // -------------------------------------------------------------------------
    // 6. Adversarial Security Suite (7 live sBPF attacks — ALL MUST BE REJECTED)
    // -------------------------------------------------------------------------
    println!("\n=== Adversarial Security Suite (Real Agave sBPF VM) ===");

    // Attack 1: Replay spent WOTS+ nullifier
    let replay_wots = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(pool, false),
            AccountMeta::new(wots_buf0, false),
            AccountMeta::new(nf_acct0, false),
        ],
        data: fin0_data,
    };
    assert_custom_err(
        send_ix(&mut svm, &payer, &[], replay_wots, 400_000),
        PqRingError::NullifierAlreadySpent,
        "Attack 1: Replay spent WOTS+ nullifier",
    );

    // Attack 2: Replay spent STARK nullifier
    let replay_stark = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(pool, false),
            AccountMeta::new(wots_buf1, false),
            AccountMeta::new(stark_buf, false),
            AccountMeta::new(nf_acct1, false),
        ],
        data: fin1_data,
    };
    assert_custom_err(
        send_ix(&mut svm, &payer, &[], replay_stark, 400_000),
        PqRingError::NullifierAlreadySpent,
        "Attack 2: Replay spent STARK nullifier",
    );

    // Attack 3: Incomplete WOTS+ buffer (only 2/3 chunks uploaded)
    let bad_wots_buf = alloc_program_account(&mut svm, program_id, WotsVerificationBuffer::LEN, 20_000_000);
    let fresh_nf = alloc_program_account(&mut svm, program_id, SpentNullifier::LEN, 2_000_000);
    for c in 0..2 {
        let slice = sig0.chunk_slice(c).unwrap();
        let mut data = Vec::with_capacity(98 + slice.len() * 32);
        data.push(2u8);
        data.push(c as u8);
        data.extend_from_slice(&pk0);
        data.extend_from_slice(&msg0);
        data.extend_from_slice(&kp0.pk_hash);
        for ch in slice {
            data.extend_from_slice(ch);
        }
        send_ix(
            &mut svm,
            &payer,
            &[],
            Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::new(bad_wots_buf, false),
                    AccountMeta::new_readonly(payer.pubkey(), true),
                ],
                data,
            },
            400_000,
        )
        .expect("upload 2/3 chunks");
    }
    let mut incomplete_fin = vec![3u8];
    incomplete_fin.extend_from_slice(&cur_sha_root);
    incomplete_fin.extend_from_slice(&[0xEEu8; 32]);
    incomplete_fin.extend_from_slice(&[0u8; 844 - 64]);
    assert_custom_err(
        send_ix(
            &mut svm,
            &payer,
            &[],
            Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::new(pool, false),
                    AccountMeta::new(bad_wots_buf, false),
                    AccountMeta::new(fresh_nf, false),
                ],
                data: incomplete_fin,
            },
            400_000,
        ),
        PqRingError::WotsIncomplete,
        "Attack 3: Finalize with only 2/3 WOTS+ chunks",
    );

    // Attack 4: 1-bit tampered WOTS+ signature chain -> WotsPkHashMismatch
    let mut tampered_slice = sig0.chunk_slice(2).unwrap().to_vec();
    tampered_slice[0][0] ^= 0x01;
    let mut data_c2 = Vec::with_capacity(98 + tampered_slice.len() * 32);
    data_c2.push(2u8);
    data_c2.push(2u8);
    data_c2.extend_from_slice(&pk0);
    data_c2.extend_from_slice(&msg0);
    data_c2.extend_from_slice(&kp0.pk_hash);
    for ch in &tampered_slice {
        data_c2.extend_from_slice(ch);
    }
    send_ix(
        &mut svm,
        &payer,
        &[],
        Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new(bad_wots_buf, false),
                AccountMeta::new_readonly(payer.pubkey(), true),
            ],
            data: data_c2,
        },
        400_000,
    )
    .expect("upload tampered chunk 2");
    let mut forged_fin = vec![3u8];
    forged_fin.extend_from_slice(&cur_sha_root);
    forged_fin.extend_from_slice(&[0xEFu8; 32]); // distinct nullifier byte so tx signature is unique in same blockhash
    forged_fin.extend_from_slice(&[0u8; 844 - 64]);
    assert_custom_err(
        send_ix(
            &mut svm,
            &payer,
            &[],
            Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::new(pool, false),
                    AccountMeta::new(bad_wots_buf, false),
                    AccountMeta::new(fresh_nf, false),
                ],
                data: forged_fin,
            },
            400_000,
        ),
        PqRingError::WotsPkHashMismatch,
        "Attack 4: 1-bit forged WOTS+ signature chain",
    );

    // Attack 5: 1-bit tampered STARK FRI query -> StarkQueryInvalid
    let bad_stark_buf = alloc_program_account(&mut svm, program_id, StarkVerificationBuffer::LEN, 80_000_000);
    for c in 0..STARK_HEADER_CHUNKS {
        let mut data = Vec::with_capacity(2 + STARK_HEADER_CHUNK_BYTES);
        data.push(6u8);
        data.push(c as u8);
        data.extend_from_slice(&hdr_bytes[c * STARK_HEADER_CHUNK_BYTES..(c + 1) * STARK_HEADER_CHUNK_BYTES]);
        send_ix(
            &mut svm,
            &payer,
            &[],
            Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::new_readonly(pool, false),
                    AccountMeta::new(bad_stark_buf, false),
                    AccountMeta::new_readonly(payer.pubkey(), true),
                ],
                data,
            },
            1_400_000,
        )
        .expect("upload valid header for tamper test");
    }
    let mut bad_q = encode_query_from_proof(&proof, 0);
    bad_q[0] ^= 0x01; // Flip 1 bit in trace evaluation!
    let mut tamper_res = Ok(0);
    for c in 0..STARK_QUERY_CHUNKS {
        let start = c * STARK_QUERY_CHUNK_BYTES;
        let end = (start + STARK_QUERY_CHUNK_BYTES).min(STARK_QUERY_BYTES);
        let mut data = Vec::with_capacity(3 + (end - start));
        data.push(7u8);
        data.push(0u8);
        data.push(c as u8);
        data.extend_from_slice(&bad_q[start..end]);
        tamper_res = send_ix(
            &mut svm,
            &payer,
            &[],
            Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::new(bad_stark_buf, false),
                    AccountMeta::new_readonly(payer.pubkey(), true),
                ],
                data,
            },
            1_400_000,
        );
    }
    assert_custom_err(
        tamper_res,
        PqRingError::StarkQueryInvalid,
        "Attack 5: 1-bit forged STARK FRI query",
    );

    // Attack 6: Finalize STARK with 0/28 verified queries -> StarkIncomplete
    assert_custom_err(
        send_ix(
            &mut svm,
            &payer,
            &[],
            Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::new(pool, false),
                    AccountMeta::new(wots_buf1, false),
                    AccountMeta::new(bad_stark_buf, false),
                    AccountMeta::new(fresh_nf, false),
                ],
                data: vec![8, 0, 0, 0, 0, 0, 0, 0, 0],
            },
            400_000,
        ),
        PqRingError::StarkIncomplete,
        "Attack 6: Finalize incomplete STARK buffer",
    );

    // Attack 7: Spoofed non-program-owned pool account -> Unauthorized
    let fake_pool = Keypair::new().pubkey();
    svm.set_account(
        fake_pool,
        Account {
            lamports: 50_000_000,
            data: vec![0u8; PqPrivacyRingPool::LEN],
            owner: system_program::ID, // NOT owned by program_id!
            executable: false,
            rent_epoch: 0,
        },
    )
    .expect("set fake pool");
    assert_custom_err(
        send_ix(
            &mut svm,
            &payer,
            &[],
            Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::new(fake_pool, false),
                    AccountMeta::new_readonly(payer.pubkey(), true),
                    AccountMeta::new_readonly(mint, false),
                    AccountMeta::new_readonly(vault, false),
                ],
                data: vec![0u8, 254u8],
            },
            200_000,
        ),
        PqRingError::Unauthorized,
        "Attack 7: Spoofed non-program-owned account",
    );

    println!("\nALL REAL AGAVE SVM BENCHMARKS & 7/7 ADVERSARIAL ATTACK TESTS PASSED!");
}
