import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import {
  computeDigits,
  computeNoteCommitment,
  computeNullifier,
  computeSpendMessageHash,
  IncrementalMerkleTree,
  wotsKeygen,
  wotsSign,
  wotsVerify,
} from "../src/wots.mjs";

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (s) => new Uint8Array(Buffer.from(s, "hex"));

test("TypeScript SDK matches Rust golden vectors byte-for-byte", () => {
  const vecPath = path.resolve(import.meta.dirname, "../../formal/vectors/wots_and_tree_vectors.json");
  const v = JSON.parse(fs.readFileSync(vecPath, "utf8"));

  const skSeed = unhex(v.wots.sk_seed);
  const pkSeed = unhex(v.wots.pk_seed);
  const msgHash = unhex(v.wots.msg_hash);

  assert.deepEqual([...computeDigits(msgHash)], v.wots.digits);
  const kp = wotsKeygen(skSeed, pkSeed);
  assert.equal(hex(kp.pkHash), v.wots.pk_hash);

  const sig = wotsSign(skSeed, pkSeed, msgHash);
  assert.equal(hex(sig.chains[0]), v.wots.sig_chain_0);
  assert.equal(hex(sig.chains[66]), v.wots.sig_chain_66);
  assert.equal(wotsVerify(pkSeed, msgHash, sig, kp.pkHash), true);

  // Tampered message must fail
  const badMsg = new Uint8Array(msgHash);
  badMsg[0] ^= 1;
  assert.equal(wotsVerify(pkSeed, badMsg, sig, kp.pkHash), false);

  // Merkle tree & commitments
  const tree = new IncrementalMerkleTree();
  assert.equal(hex(tree.currentRoot()), v.tree.empty_root);
  const mint = unhex(v.tree.mint);
  const c0 = computeNoteCommitment(10_000_000n, mint, kp.pkHash, new Uint8Array(32).fill(0xcc));
  assert.equal(hex(c0), v.tree.commitment_0);
  const r0 = tree.insert(c0);
  assert.equal(hex(r0.root), v.tree.root_after_0);

  const c1 = computeNoteCommitment(
    4_250_000n,
    mint,
    new Uint8Array(32).fill(0xdd),
    new Uint8Array(32).fill(0xee),
  );
  assert.equal(hex(c1), v.tree.commitment_1);
  const r1 = tree.insert(c1);
  assert.equal(hex(r1.root), v.tree.root_after_1);

  const nf0 = computeNullifier(skSeed, 0);
  assert.equal(hex(nf0), v.tree.nullifier_0);

  const spendHash = computeSpendMessageHash({
    pool: new Uint8Array(32).fill(1),
    root: r1.root,
    nullifier: nf0,
    outCommitment1: c0,
    outCommitment2: c1,
    recipient: new Uint8Array(32).fill(5),
    withdrawAmount: 500_000n,
    sealedNotesHash: new Uint8Array(32).fill(6),
    relayer: new Uint8Array(32).fill(7),
    relayerFee: 1_000n,
    expirySlot: 42_000n,
  });
  assert.equal(hex(spendHash), v.tree.spend_msg_hash);
});
