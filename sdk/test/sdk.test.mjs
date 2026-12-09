import assert from "node:assert/strict";
import test from "node:test";
import {
  ACCOUNT_SIZES,
  buildFinalizeStarkPrivateSpendIx,
  buildInitPoolIx,
  buildSetPqUpgradeAuthorityIx,
  buildUploadStarkHeaderChunkIxs,
  buildUploadStarkQueryChunkIxs,
  computePokosCommitment,
  decodeNullifierAccount,
  decodePoolAccount,
  decodeUpgradeConfigAccount,
  decodeWotsBufferAccount,
  DISCRIMINATORS,
  IncrementalMerkleTree,
  IX_TAG,
  MAX_SAFE_IX_DATA_BYTES,
  PqPrivacyRingClient,
  SOLANA_LEGACY_MTU_BYTES,
  STARK_HEADER_BYTES,
  STARK_QUERY_BYTES,
  verifyMerklePath,
  verifyPokosCommitment,
  wotsVerify,
} from "../src/index.mjs";

const pk = (b) => new Uint8Array(32).fill(b);

test("IncrementalMerkleTree proof generation & verification across multiple leaves", () => {
  const tree = new IncrementalMerkleTree();
  const leaves = Array.from({ length: 8 }, (_, i) => pk(i + 1));
  for (const leaf of leaves) tree.insert(leaf);

  for (let i = 0; i < leaves.length; i += 1) {
    const proof = tree.getProof(i);
    assert.equal(verifyMerklePath(proof.leaf, proof.leafIndex, proof.siblings, proof.root), true);
    const badLeaf = new Uint8Array(proof.leaf);
    badLeaf[0] ^= 1;
    assert.equal(verifyMerklePath(badLeaf, proof.leafIndex, proof.siblings, proof.root), false);
  }
});

test("All 9 Pinocchio instruction wire builders obey exact byte lengths & Solana 1,232B MTU", () => {
  const programId = "PQPR111111111111111111111111111111111111111";
  const pool = "Pool111111111111111111111111111111111111111";
  const vault = "Vlt1111111111111111111111111111111111111111";
  const mint = "Mint111111111111111111111111111111111111111";
  const user = "User111111111111111111111111111111111111111";
  const sys = "11111111111111111111111111111111";

  // Tag 0: InitPool
  const initIx = buildInitPoolIx({ programId, pool, authority: user, mint, vault, bump: 254 });
  assert.equal(initIx.data[0], IX_TAG.INIT_POOL);
  assert.equal(initIx.data.length, 2);
  assert.equal(initIx.data[1], 254);

  // Full PqPrivacyRingClient flow: Tag 1 (Deposit), Tag 2 (3x WOTS chunks), Tag 3 (FinalizeWots)
  const client = new PqPrivacyRingClient({
    programId,
    pool,
    poolBytes: pk(0x11),
    mintBytes: pk(0x22),
    vault,
    systemProgram: sys,
  });

  const dep = client.prepareShieldDeposit({ depositor: user, amount: 10_000_000n });
  assert.equal(dep.instruction.data[0], IX_TAG.SHIELD_DEPOSIT);
  assert.equal(dep.instruction.data.length, 1 + 72);
  assert.equal(dep.instruction.accounts.length, 4);

  const plan = client.prepareWotsSpendPlan({
    note: dep.note,
    owner: user,
    wotsBuffer: "WotsBuf111111111111111111111111111111111111",
    nullifierAccount: "Null111111111111111111111111111111111111111",
    recipient: "Recip11111111111111111111111111111111111111",
    recipientBytes: pk(0x55),
    relayer: "Relay11111111111111111111111111111111111111",
    relayerBytes: pk(0x66),
    out1Amount: 4_000_000n,
    out2Amount: 2_450_000n,
    withdrawAmount: 3_500_000n,
    relayerFee: 50_000n,
    spentSlot: 312_000_000n,
    expirySlot: 312_000_500n,
  });

  // Verify WOTS+ signature cryptographically
  assert.equal(wotsVerify(dep.note.keypair.pkSeed, plan.msgHash, plan.signature, dep.note.keypair.pkHash), true);
  assert.equal(plan.uploadIxs.length, 3);
  assert.deepEqual(
    plan.uploadIxs.map((ix) => ix.data.length),
    [1 + 97 + 23 * 32, 1 + 97 + 22 * 32, 1 + 97 + 22 * 32], // 834, 802, 802
  );
  assert.equal(plan.finalizeIx.data[0], IX_TAG.FINALIZE_WOTS_SPEND);
  assert.equal(plan.finalizeIx.data.length, 1 + 844);
  assert.equal(plan.finalizeIx.accounts.length, 6);

  // Conservation check rejects invalid split
  assert.throws(() =>
    client.prepareWotsSpendPlan({
      note: dep.note,
      owner: user,
      wotsBuffer: "W",
      nullifierAccount: "N",
      recipient: "R",
      recipientBytes: pk(1),
      withdrawAmount: 9_999_999n,
    }),
  );

  // Tag 4: Classical-to-PQ Migration + Ed25519-PoKoS
  const classicalSeed = pk(0x77);
  const mig = client.prepareClassicalToPqMigration({
    migrator: user,
    classicalNullifierAccount: "MigNf11111111111111111111111111111111111111",
    classicalNullifier: pk(0x88),
    classicalSeed,
    amount: 5_000_000n,
    slot: 312_000_100n,
  });
  assert.equal(mig.instruction.data[0], IX_TAG.MIGRATE_CLASSICAL_TO_PQ);
  assert.equal(mig.instruction.data.length, 1 + 112);
  assert.equal(
    verifyPokosCommitment(classicalSeed, mig.migratedNote.keypair.pkHash, mig.pokosCommitment),
    true,
  );

  // Tag 5: SetPqUpgradeAuthority
  const upg = client.prepareUpgradeAuthorityRotation({
    configAccount: "Cfg1111111111111111111111111111111111111111",
    authority: user,
    pqMultisigAuthority: pk(0x99),
    emergencyTimelockSlots: 432_000n,
    classicalSeed,
    recoveryPqPkHash: mig.migratedNote.keypair.pkHash,
  });
  assert.equal(upg.instruction.data[0], IX_TAG.SET_PQ_UPGRADE_AUTHORITY);
  assert.equal(upg.instruction.data.length, 1 + 72);
  assert.deepEqual(upg.seedPokosRecoveryHash, computePokosCommitment(classicalSeed, mig.migratedNote.keypair.pkHash));

  // Tag 6: UploadStarkHeaderChunk (2 x 658B)
  const starkHdr = new Uint8Array(STARK_HEADER_BYTES).fill(0xab);
  const hdrIxs = buildUploadStarkHeaderChunkIxs({
    programId,
    pool,
    starkBuffer: "StarkBuf11111111111111111111111111111111111",
    owner: user,
    encodedHeader: starkHdr,
  });
  assert.equal(hdrIxs.length, 2);
  assert.deepEqual(hdrIxs.map((ix) => ix.data.length), [658, 658]);

  // Tag 7: UploadStarkQueryChunk (5 chunks <= 771B)
  const starkQ = new Uint8Array(STARK_QUERY_BYTES).fill(0xcd);
  const qIxs = buildUploadStarkQueryChunkIxs({
    programId,
    starkBuffer: "StarkBuf11111111111111111111111111111111111",
    owner: user,
    queryIdx: 17,
    encodedQuery: starkQ,
  });
  assert.equal(qIxs.length, 5);
  assert.deepEqual(qIxs.map((ix) => ix.data.length), [771, 771, 771, 771, 691]);
  assert.equal(qIxs[0].data[1], 17);

  // Tag 8: FinalizeStarkPrivateSpend
  const finStark = buildFinalizeStarkPrivateSpendIx({
    programId,
    pool,
    wotsBuffer: "WotsBuf111111111111111111111111111111111111",
    starkBuffer: "StarkBuf11111111111111111111111111111111111",
    nullifierAccount: "Null111111111111111111111111111111111111111",
    vault,
    recipient: "Recip11111111111111111111111111111111111111",
    slot: 312_000_200n,
  });
  assert.equal(finStark.data[0], IX_TAG.FINALIZE_STARK_PRIVATE_SPEND);
  assert.equal(finStark.data.length, 9);

  // Verify every single instruction stays well under Solana's 1,232B MTU
  const allIxs = [initIx, dep.instruction, ...plan.allInstructions, mig.instruction, upg.instruction, ...hdrIxs, ...qIxs, finStark];
  for (const ix of allIxs) {
    assert.ok(ix.data.length <= MAX_SAFE_IX_DATA_BYTES);
    assert.ok(ix.data.length < SOLANA_LEGACY_MTU_BYTES);
  }
});

test("Binary zero-copy account decoders match Pinocchio #[repr(C)] layouts", () => {
  const te = new TextEncoder();

  // Pool account
  const poolRaw = new Uint8Array(ACCOUNT_SIZES.POOL);
  poolRaw.set(te.encode(DISCRIMINATORS.POOL), 0);
  poolRaw.set(pk(0x10), 8);
  const dvPool = new DataView(poolRaw.buffer);
  dvPool.setUint32(104, 7, true);
  poolRaw[108] = 3;
  poolRaw[109] = 3;
  poolRaw[110] = 254;
  dvPool.setUint32(112, 7, true);
  dvPool.setBigUint64(120, 42_000_000n, true);
  poolRaw.set(pk(0xee), 128 + 3 * 32);
  const pool = decodePoolAccount(poolRaw);
  assert.equal(pool.nextLeafIndex, 7);
  assert.equal(pool.totalShieldedBalance, 42_000_000n);
  assert.deepEqual(pool.currentRoot, pk(0xee));

  // WOTS buffer
  const wotsRaw = new Uint8Array(ACCOUNT_SIZES.WOTS_BUFFER);
  wotsRaw.set(te.encode(DISCRIMINATORS.WOTS_BUF), 0);
  wotsRaw[136] = 0b111;
  wotsRaw[137] = 1;
  const wots = decodeWotsBufferAccount(wotsRaw);
  assert.equal(wots.isComplete, true);
  assert.equal(wots.verified, true);

  // SpentNullifier
  const nfRaw = new Uint8Array(ACCOUNT_SIZES.SPENT_NULLIFIER);
  nfRaw.set(te.encode(DISCRIMINATORS.NULLIFIER), 0);
  nfRaw.set(pk(0xaa), 8);
  new DataView(nfRaw.buffer).setBigUint64(40, 312_045_999n, true);
  nfRaw[48] = 1;
  const nf = decodeNullifierAccount(nfRaw);
  assert.equal(nf.spent, true);
  assert.equal(nf.spentSlot, 312_045_999n);
  assert.deepEqual(nf.nullifier, pk(0xaa));

  // UpgradeConfig
  const cfgRaw = new Uint8Array(ACCOUNT_SIZES.UPGRADE_CONFIG);
  cfgRaw.set(te.encode(DISCRIMINATORS.UPGRADE_CFG), 0);
  cfgRaw.set(pk(0xbb), 40);
  new DataView(cfgRaw.buffer).setBigUint64(72, 432_000n, true);
  cfgRaw.set(pk(0xcc), 80);
  const cfg = decodeUpgradeConfigAccount(cfgRaw);
  assert.equal(cfg.emergencyTimelockSlots, 432_000n);
  assert.deepEqual(cfg.seedPokosRecoveryHash, pk(0xcc));

  // SetPqUpgradeAuthority direct builder sanity check
  const direct = buildSetPqUpgradeAuthorityIx({
    programId: "P",
    configAccount: "C",
    authority: "A",
    pqMultisigAuthority: pk(0xbb),
    emergencyTimelockSlots: 432_000n,
    seedPokosRecoveryHash: pk(0xcc),
  });
  assert.equal(direct.data.length, 73);
});
