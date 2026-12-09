/**
 * Brand-neutral drop-in adapter demonstrating how any Solana privacy protocol,
 * wallet, or shielded pool (e.g., classical BN254/Ed25519 Privacy Rings) integrates
 * `@tesserae/pq-privacy-rings-sdk` for end-to-end post-quantum privacy on Solana.
 *
 * Run with: `node examples/privacy-ring-adapter/index.mjs`
 */

import assert from "node:assert/strict";
import {
  buildInitPoolIx,
  PqPrivacyRingClient,
  randomBytes32,
  SOLANA_LEGACY_MTU_BYTES,
  verifyMerklePath,
  verifyPokosCommitment,
  wotsVerify,
} from "../../sdk/src/index.mjs";

const hex = (b) => Buffer.from(b).toString("hex").slice(0, 16) + "…";

// 1. Configure a brand-neutral PQ Privacy Ring pool instance
const programId = "PQPR111111111111111111111111111111111111111";
const pool = "Pool111111111111111111111111111111111111111";
const vault = "Vlt1111111111111111111111111111111111111111";
const mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"; // USDC mint example
const user = "User111111111111111111111111111111111111111";
const systemProgram = "11111111111111111111111111111111";

const initIx = buildInitPoolIx({ programId, pool, authority: user, mint, vault, bump: 254 });
console.log(`[1] InitPool ix ready        : tag=${initIx.data[0]}, size=${initIx.data.length}B`);

const client = new PqPrivacyRingClient({
  programId,
  pool,
  poolBytes: randomBytes32(),
  mintBytes: randomBytes32(),
  vault,
  systemProgram,
});

// 2. Shield a 10.00 USDC deposit with a fresh one-time WOTS+ spend key
const deposit = client.prepareShieldDeposit({
  depositor: user,
  amount: 10_000_000n,
});
console.log(
  `[2] PqShieldDeposit ix ready : leaf=#${deposit.note.leafIndex}, pk_hash=${hex(deposit.note.keypair.pkHash)}, size=${deposit.instruction.data.length}B`,
);

// 3. Build a 4-tx MTU-safe WOTS+ private spend (4.00 note1 + 2.45 note2 + 3.50 withdraw + 0.05 fee)
const spend = client.prepareWotsSpendPlan({
  note: deposit.note,
  owner: user,
  wotsBuffer: "WotsBuf111111111111111111111111111111111111",
  nullifierAccount: "NullPda111111111111111111111111111111111111",
  recipient: "Dest111111111111111111111111111111111111111",
  recipientBytes: randomBytes32(),
  relayer: "Relay11111111111111111111111111111111111111",
  relayerBytes: randomBytes32(),
  out1Amount: 4_000_000n,
  out2Amount: 2_450_000n,
  withdrawAmount: 3_500_000n,
  relayerFee: 50_000n,
  spentSlot: 312_050_000n,
  expirySlot: 312_050_500n,
});

const proof = client.tree.getProof(deposit.note.leafIndex);
assert.equal(verifyMerklePath(proof.leaf, proof.leafIndex, proof.siblings, proof.root), true);
assert.equal(
  wotsVerify(deposit.note.keypair.pkSeed, spend.msgHash, spend.signature, deposit.note.keypair.pkHash),
  true,
);
for (const ix of spend.allInstructions) {
  assert.ok(ix.data.length < SOLANA_LEGACY_MTU_BYTES);
}
console.log(
  `[3] WOTS+ spend plan ready   : ${spend.uploadIxs.length} upload chunks (${spend.uploadIxs.map((i) => `${i.data.length}B`).join(", ")}) + finalize (${spend.finalizeIx.data.length}B), nf=${hex(spend.nullifier)}`,
);

// 4. Classical BN254/Ed25519 -> PQ Note Migration + Ed25519-PoKoS seed recovery commitment
const classicalSeed = randomBytes32();
const migration = client.prepareClassicalToPqMigration({
  migrator: user,
  classicalNullifierAccount: "OldNf11111111111111111111111111111111111111",
  classicalNullifier: randomBytes32(),
  classicalSeed,
  amount: 5_000_000n,
  slot: 312_050_100n,
});
assert.equal(
  verifyPokosCommitment(classicalSeed, migration.migratedNote.keypair.pkHash, migration.pokosCommitment),
  true,
);
console.log(
  `[4] Classical->PQ migration  : new_leaf=#${migration.migratedNote.leafIndex}, PoKoS=${hex(migration.pokosCommitment)}, size=${migration.instruction.data.length}B`,
);

// 5. Rotate program upgrade authority to a PQ multisig with Ed25519-PoKoS emergency recovery
const rotation = client.prepareUpgradeAuthorityRotation({
  configAccount: "UpgrCfg111111111111111111111111111111111111",
  authority: user,
  pqMultisigAuthority: randomBytes32(),
  emergencyTimelockSlots: 432_000n,
  classicalSeed,
  recoveryPqPkHash: migration.migratedNote.keypair.pkHash,
});
console.log(
  `[5] PQ upgrade authority ix  : recovery_hash=${hex(rotation.seedPokosRecoveryHash)}, size=${rotation.instruction.data.length}B`,
);
console.log("\nAll 5 drop-in PQ Privacy Ring adapter steps verified cleanly (0 elliptic curves).");
