import {
  computeNoteCommitment,
  computeNullifier,
  computePokosCommitment,
  computeSpendMessageHash,
  IncrementalMerkleTree,
  randomBytes32,
  wotsKeygen,
  wotsSign,
} from "./wots.mjs";
import {
  buildFinalizeWotsSpendIx,
  buildMigrateClassicalToPqIx,
  buildSetPqUpgradeAuthorityIx,
  buildShieldDepositIx,
  buildUploadWotsChunkIxs,
  decodePoolAccount,
} from "./instructions.mjs";

/**
 * Convert a framework-agnostic SDK instruction spec into a `@solana/web3.js` `TransactionInstruction`.
 */
export function toWeb3Instruction(ix, PublicKeyCtor, TransactionInstructionCtor) {
  return new TransactionInstructionCtor({
    programId: ix.programId instanceof PublicKeyCtor ? ix.programId : new PublicKeyCtor(ix.programId),
    keys: ix.accounts.map((a) => ({
      pubkey: a.pubkey instanceof PublicKeyCtor ? a.pubkey : new PublicKeyCtor(a.pubkey),
      isSigner: a.isSigner,
      isWritable: a.isWritable,
    })),
    data: Buffer.from(ix.data),
  });
}

/**
 * Fetch and decode a live `PqPrivacyRingPool` account from any Solana JSON-RPC endpoint.
 */
export async function fetchPoolState(rpcUrl, poolPubkeyBase58) {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "getAccountInfo",
      params: [poolPubkeyBase58, { encoding: "base64", commitment: "confirmed" }],
    }),
  });
  if (!res.ok) {
    throw new Error(`Solana RPC HTTP ${res.status}`);
  }
  const payload = await res.json();
  if (payload.error) {
    throw new Error(`Solana RPC error: ${payload.error.message}`);
  }
  const value = payload?.result?.value;
  if (!value || !Array.isArray(value.data)) {
    return null;
  }
  const bytes = new Uint8Array(Buffer.from(value.data[0], "base64"));
  return decodePoolAccount(bytes);
}

/**
 * High-level zero-dependency client for Hash-Based PQ Privacy Rings on Solana.
 * Manages one-time WOTS+ spend keys, local depth-20 SHA-256 Merkle sync, and MTU-safe
 * instruction batches ready for `@solana/web3.js` or `@solana/kit`.
 */
export class PqPrivacyRingClient {
  constructor({ programId, pool, poolBytes, mintBytes, vault = null, systemProgram = null }) {
    this.programId = programId;
    this.pool = pool;
    this.poolBytes = poolBytes;
    this.mintBytes = mintBytes;
    this.vault = vault;
    this.systemProgram = systemProgram;
    this.tree = new IncrementalMerkleTree();
  }

  /**
   * Generate a fresh one-time WOTS+ note and build its `PqShieldDeposit` instruction.
   */
  prepareShieldDeposit({ depositor, amount, skSeed = randomBytes32(), pkSeed = randomBytes32(), rho = randomBytes32() }) {
    const keypair = wotsKeygen(skSeed, pkSeed);
    const commitment = computeNoteCommitment(amount, this.mintBytes, keypair.pkHash, rho);
    const { leafIndex, root } = this.tree.insert(commitment);
    const instruction = buildShieldDepositIx({
      programId: this.programId,
      pool: this.pool,
      depositor,
      vault: this.vault,
      systemProgram: this.systemProgram,
      amount,
      pkHash: keypair.pkHash,
      rho,
    });
    return {
      note: {
        amount: BigInt(amount),
        leafIndex,
        commitment,
        rho,
        keypair,
      },
      newRoot: root,
      instruction,
    };
  }

  /**
   * Build the complete 4-transaction MTU-safe WOTS+ private spend plan:
   * - 3x `UploadWotsChunk` instructions (`834B`, `802B`, `802B` payloads)
   * - 1x `FinalizeWotsSpend` instruction (`885B` payload)
   */
  prepareWotsSpendPlan({
    note,
    owner,
    wotsBuffer,
    nullifierAccount,
    recipient,
    recipientBytes,
    relayer = null,
    relayerBytes = new Uint8Array(32),
    out1Amount = 0n,
    out2Amount = 0n,
    withdrawAmount = 0n,
    relayerFee = 0n,
    sealedNotesHash = new Uint8Array(32),
    spentSlot = 0n,
    expirySlot = 0n,
  }) {
    const totalOut = BigInt(out1Amount) + BigInt(out2Amount) + BigInt(withdrawAmount) + BigInt(relayerFee);
    if (totalOut !== BigInt(note.amount)) {
      throw new Error(`Value conservation mismatch: in=${note.amount}, out=${totalOut}`);
    }

    const proof = this.tree.getProof(note.leafIndex);
    const nullifier = computeNullifier(note.keypair.skSeed, note.leafIndex);

    const out1Kp = wotsKeygen(randomBytes32(), randomBytes32());
    const out1Rho = randomBytes32();
    const out1Comm = BigInt(out1Amount) > 0n
      ? computeNoteCommitment(out1Amount, this.mintBytes, out1Kp.pkHash, out1Rho)
      : new Uint8Array(32);

    const out2Kp = wotsKeygen(randomBytes32(), randomBytes32());
    const out2Rho = randomBytes32();
    const out2Comm = BigInt(out2Amount) > 0n
      ? computeNoteCommitment(out2Amount, this.mintBytes, out2Kp.pkHash, out2Rho)
      : new Uint8Array(32);

    const msgHash = computeSpendMessageHash({
      pool: this.poolBytes,
      root: proof.root,
      nullifier,
      outCommitment1: out1Comm,
      outCommitment2: out2Comm,
      recipient: recipientBytes,
      withdrawAmount,
      sealedNotesHash,
      relayer: relayerBytes,
      relayerFee,
      expirySlot,
    });

    const signature = wotsSign(note.keypair.skSeed, note.keypair.pkSeed, msgHash);

    const uploadIxs = buildUploadWotsChunkIxs({
      programId: this.programId,
      wotsBuffer,
      owner,
      pkSeed: note.keypair.pkSeed,
      msgHash,
      expectedPkHash: note.keypair.pkHash,
      signature,
    });

    const finalizeIx = buildFinalizeWotsSpendIx({
      programId: this.programId,
      pool: this.pool,
      wotsBuffer,
      nullifierAccount,
      vault: this.vault,
      recipient,
      relayer,
      root: proof.root,
      nullifier,
      spentSlot,
      inAmount: note.amount,
      inRho: note.rho,
      leafIndex: note.leafIndex,
      merkleSiblings: proof.siblings,
      out1: { amount: BigInt(out1Amount), pkHash: out1Kp.pkHash, rho: out1Rho },
      out2: { amount: BigInt(out2Amount), pkHash: out2Kp.pkHash, rho: out2Rho },
      withdrawAmount: BigInt(withdrawAmount),
      relayerFee: BigInt(relayerFee),
    });

    return {
      nullifier,
      msgHash,
      signature,
      uploadIxs,
      finalizeIx,
      allInstructions: [...uploadIxs, finalizeIx],
      outputNotes: [
        BigInt(out1Amount) > 0n ? { amount: BigInt(out1Amount), keypair: out1Kp, rho: out1Rho, commitment: out1Comm } : null,
        BigInt(out2Amount) > 0n ? { amount: BigInt(out2Amount), keypair: out2Kp, rho: out2Rho, commitment: out2Comm } : null,
      ],
    };
  }

  /**
   * Prepare an atomic classical-to-PQ migration instruction + `Ed25519-PoKoS` seed recovery hash.
   */
  prepareClassicalToPqMigration({
    migrator,
    classicalNullifierAccount,
    classicalNullifier,
    classicalSeed = null,
    amount,
    slot = 0n,
    skSeed = randomBytes32(),
    pkSeed = randomBytes32(),
    rho = randomBytes32(),
  }) {
    const newKeypair = wotsKeygen(skSeed, pkSeed);
    const commitment = computeNoteCommitment(amount, this.mintBytes, newKeypair.pkHash, rho);
    const { leafIndex, root } = this.tree.insert(commitment);
    const pokosCommitment = classicalSeed
      ? computePokosCommitment(classicalSeed, newKeypair.pkHash)
      : null;

    const instruction = buildMigrateClassicalToPqIx({
      programId: this.programId,
      pool: this.pool,
      classicalNullifierAccount,
      migrator,
      classicalNullifier,
      amount,
      newPqPkHash: newKeypair.pkHash,
      newRho: rho,
      slot,
    });

    return {
      migratedNote: {
        amount: BigInt(amount),
        leafIndex,
        commitment,
        rho,
        keypair: newKeypair,
      },
      newRoot: root,
      pokosCommitment,
      instruction,
    };
  }

  /**
   * Build `SetPqUpgradeAuthority` instruction binding PQ multisig + `Ed25519-PoKoS` backup.
   */
  prepareUpgradeAuthorityRotation({
    configAccount,
    authority,
    pqMultisigAuthority,
    emergencyTimelockSlots,
    classicalSeed,
    recoveryPqPkHash,
  }) {
    const seedPokosRecoveryHash = computePokosCommitment(classicalSeed, recoveryPqPkHash);
    const instruction = buildSetPqUpgradeAuthorityIx({
      programId: this.programId,
      configAccount,
      authority,
      pqMultisigAuthority,
      emergencyTimelockSlots,
      seedPokosRecoveryHash,
    });
    return { seedPokosRecoveryHash, instruction };
  }
}
