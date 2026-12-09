import {
  ROOT_HISTORY_SIZE,
  TREE_DEPTH,
  WOTS_CHAINS,
  WOTS_CHUNK_RANGES,
} from "./wots.mjs";

/**
 * Pinocchio PQ Privacy Rings instruction discriminants (`program/src/lib.rs`).
 */
export const IX_TAG = Object.freeze({
  INIT_POOL: 0,
  SHIELD_DEPOSIT: 1,
  UPLOAD_WOTS_CHUNK: 2,
  FINALIZE_WOTS_SPEND: 3,
  MIGRATE_CLASSICAL_TO_PQ: 4,
  SET_PQ_UPGRADE_AUTHORITY: 5,
  UPLOAD_STARK_HEADER_CHUNK: 6,
  UPLOAD_STARK_QUERY_CHUNK: 7,
  FINALIZE_STARK_PRIVATE_SPEND: 8,
});

/**
 * Custom Solana program error codes (`PqRingError` in `program/src/lib.rs`).
 */
export const PQ_RING_ERROR = Object.freeze({
  0x6000: "InvalidInstruction",
  0x6001: "AccountTooSmall",
  0x6002: "AlreadyInitialized",
  0x6003: "NotInitialized",
  0x6004: "TreeFull",
  0x6005: "UnknownRoot",
  0x6006: "NullifierAlreadySpent",
  0x6007: "InvalidWotsChunk",
  0x6008: "WotsIncomplete",
  0x6009: "WotsPkHashMismatch",
  0x600a: "InvalidMerklePath",
  0x600b: "ValueConservationFailed",
  0x600c: "Unauthorized",
  0x600d: "ArithmeticOverflow",
  0x600e: "StarkHeaderInvalid",
  0x600f: "StarkQueryInvalid",
  0x6010: "StarkIncomplete",
  0x6011: "StarkMsgBindingMismatch",
});

export const DISCRIMINATORS = Object.freeze({
  POOL: "PQPOOL01",
  WOTS_BUF: "PQWBUF01",
  STARK_BUF: "PQSTKB01",
  NULLIFIER: "PQNULL01",
  UPGRADE_CFG: "PQUPGR01",
});

export const SOLANA_LEGACY_MTU_BYTES = 1232;
export const MAX_SAFE_IX_DATA_BYTES = 960;

export const STARK_HEADER_BYTES = 1312;
export const STARK_HEADER_CHUNK_BYTES = 656;
export const STARK_HEADER_CHUNKS = 2;

export const STARK_QUERY_BYTES = 3760;
export const STARK_QUERY_CHUNK_BYTES = 768;
export const STARK_QUERY_CHUNKS = 5;

/**
 * Exact `#[repr(C)]` account byte lengths matching `program/src/state.rs`.
 */
export const ACCOUNT_SIZES = Object.freeze({
  // 8+32*3+4+1+1+1+1+4+4+8 + 32*32 + 20*32 + 32*32 + 20*32 = 128 + 3328 = 3456
  POOL: 3456,
  // 8+32*4+1+1+6 + 67*32 = 144 + 2144 = 2288
  WOTS_BUFFER: 2288,
  // 8+32+8+1+7 = 56
  SPENT_NULLIFIER: 56,
  // 8+32+32+8+32 = 112
  UPGRADE_CONFIG: 112,
});

function assertBytes(value, expectedLen, name) {
  if (!(value instanceof Uint8Array) || value.length !== expectedLen) {
    throw new Error(`${name} must be a Uint8Array of length ${expectedLen}`);
  }
}

function u32le(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, Number(n) >>> 0, true);
  return b;
}

function u64le(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), true);
  return b;
}

function concatBytes(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function assertMtuSafe(data, label) {
  if (data.length > MAX_SAFE_IX_DATA_BYTES) {
    throw new Error(
      `${label} instruction data (${data.length}B) exceeds safe MTU threshold (${MAX_SAFE_IX_DATA_BYTES}B)`,
    );
  }
}

/**
 * Tag 0 (`InitPool`): Initialize dual SHA-256 + Poseidon2 depth-20 shielded pool.
 */
export function buildInitPoolIx({ programId, pool, authority, mint, vault, bump = 255 }) {
  const data = new Uint8Array([IX_TAG.INIT_POOL, bump & 0xff]);
  return {
    programId,
    accounts: [
      { pubkey: pool, isSigner: false, isWritable: true },
      { pubkey: authority, isSigner: true, isWritable: false },
      { pubkey: mint, isSigner: false, isWritable: false },
      { pubkey: vault, isSigner: false, isWritable: false },
    ],
    data,
  };
}

/**
 * Tag 1 (`PqShieldDeposit`): Deposit & insert dual SHA-256 + Poseidon2 commitments.
 * Pass `vault` and `systemProgram` to execute real native SOL lamport deposit CPI.
 */
export function buildShieldDepositIx({
  programId,
  pool,
  depositor,
  vault = null,
  systemProgram = null,
  amount,
  pkHash,
  rho,
}) {
  assertBytes(pkHash, 32, "pkHash");
  assertBytes(rho, 32, "rho");
  const data = concatBytes([
    new Uint8Array([IX_TAG.SHIELD_DEPOSIT]),
    u64le(amount),
    pkHash,
    rho,
  ]);
  const accounts = [
    { pubkey: pool, isSigner: false, isWritable: true },
    { pubkey: depositor, isSigner: true, isWritable: true },
  ];
  if (vault && systemProgram) {
    accounts.push(
      { pubkey: vault, isSigner: false, isWritable: true },
      { pubkey: systemProgram, isSigner: false, isWritable: false },
    );
  }
  return { programId, accounts, data };
}

/**
 * Tag 2 (`UploadWotsChunk`): Split a 67-chain (2,144B) WOTS+ signature into 3 MTU-safe
 * Solana instructions (`834B`, `802B`, `802B` data payloads).
 */
export function buildUploadWotsChunkIxs({
  programId,
  wotsBuffer,
  owner,
  pkSeed,
  msgHash,
  expectedPkHash,
  signature,
}) {
  assertBytes(pkSeed, 32, "pkSeed");
  assertBytes(msgHash, 32, "msgHash");
  assertBytes(expectedPkHash, 32, "expectedPkHash");
  if (!signature || !Array.isArray(signature.chains) || signature.chains.length !== WOTS_CHAINS) {
    throw new Error(`signature.chains must contain ${WOTS_CHAINS} 32-byte elements`);
  }
  return WOTS_CHUNK_RANGES.map(([start, end], chunkIdx) => {
    const chunkChains = signature.chains.slice(start, end);
    for (let i = 0; i < chunkChains.length; i += 1) {
      assertBytes(chunkChains[i], 32, `signature.chains[${start + i}]`);
    }
    const data = concatBytes([
      new Uint8Array([IX_TAG.UPLOAD_WOTS_CHUNK, chunkIdx]),
      pkSeed,
      msgHash,
      expectedPkHash,
      ...chunkChains,
    ]);
    assertMtuSafe(data, `UploadWotsChunk[${chunkIdx}]`);
    return {
      programId,
      accounts: [
        { pubkey: wotsBuffer, isSigner: false, isWritable: true },
        { pubkey: owner, isSigner: true, isWritable: false },
      ],
      data,
    };
  });
}

/**
 * Tag 3 (`FinalizeWotsSpend`): Finalize direct WOTS+ spend (`917B` data, fits single legacy tx).
 */
export function buildFinalizeWotsSpendIx({
  programId,
  pool,
  wotsBuffer,
  nullifierAccount,
  vault = null,
  recipient = null,
  relayer = null,
  root,
  nullifier,
  spentSlot,
  inAmount,
  inRho,
  leafIndex,
  merkleSiblings,
  out1,
  out2,
  withdrawAmount,
  relayerFee = 0n,
}) {
  assertBytes(root, 32, "root");
  assertBytes(nullifier, 32, "nullifier");
  assertBytes(inRho, 32, "inRho");
  if (!Array.isArray(merkleSiblings) || merkleSiblings.length !== TREE_DEPTH) {
    throw new Error(`merkleSiblings must have ${TREE_DEPTH} 32-byte nodes`);
  }
  for (let i = 0; i < TREE_DEPTH; i += 1) {
    assertBytes(merkleSiblings[i], 32, `merkleSiblings[${i}]`);
  }
  assertBytes(out1.pkHash, 32, "out1.pkHash");
  assertBytes(out1.rho, 32, "out1.rho");
  assertBytes(out2.pkHash, 32, "out2.pkHash");
  assertBytes(out2.rho, 32, "out2.rho");

  const data = concatBytes([
    new Uint8Array([IX_TAG.FINALIZE_WOTS_SPEND]),
    root,
    nullifier,
    u64le(spentSlot),
    u64le(inAmount),
    inRho,
    u32le(leafIndex),
    ...merkleSiblings,
    u64le(out1.amount),
    out1.pkHash,
    out1.rho,
    u64le(out2.amount),
    out2.pkHash,
    out2.rho,
    u64le(withdrawAmount),
    u64le(relayerFee),
  ]);
  assertMtuSafe(data, "FinalizeWotsSpend");

  const accounts = [
    { pubkey: pool, isSigner: false, isWritable: true },
    { pubkey: wotsBuffer, isSigner: false, isWritable: true },
    { pubkey: nullifierAccount, isSigner: false, isWritable: true },
  ];
  if (vault && recipient) {
    accounts.push(
      { pubkey: vault, isSigner: false, isWritable: true },
      { pubkey: recipient, isSigner: false, isWritable: true },
    );
    if (relayer) {
      accounts.push({ pubkey: relayer, isSigner: false, isWritable: true });
    }
  }
  return { programId, accounts, data };
}

/**
 * Tag 4 (`MigrateClassicalToPq`): Atomically burn classical nullifier and mint PQ note.
 */
export function buildMigrateClassicalToPqIx({
  programId,
  pool,
  classicalNullifierAccount,
  migrator,
  classicalNullifier,
  amount,
  newPqPkHash,
  newRho,
  slot,
}) {
  assertBytes(classicalNullifier, 32, "classicalNullifier");
  assertBytes(newPqPkHash, 32, "newPqPkHash");
  assertBytes(newRho, 32, "newRho");
  const data = concatBytes([
    new Uint8Array([IX_TAG.MIGRATE_CLASSICAL_TO_PQ]),
    classicalNullifier,
    u64le(amount),
    newPqPkHash,
    newRho,
    u64le(slot),
  ]);
  return {
    programId,
    accounts: [
      { pubkey: pool, isSigner: false, isWritable: true },
      { pubkey: classicalNullifierAccount, isSigner: false, isWritable: true },
      { pubkey: migrator, isSigner: true, isWritable: false },
    ],
    data,
  };
}

/**
 * Tag 5 (`SetPqUpgradeAuthority`): Bind PQ multisig authority and `Ed25519-PoKoS` backup hash.
 */
export function buildSetPqUpgradeAuthorityIx({
  programId,
  configAccount,
  authority,
  pqMultisigAuthority,
  emergencyTimelockSlots,
  seedPokosRecoveryHash,
}) {
  assertBytes(pqMultisigAuthority, 32, "pqMultisigAuthority");
  assertBytes(seedPokosRecoveryHash, 32, "seedPokosRecoveryHash");
  const data = concatBytes([
    new Uint8Array([IX_TAG.SET_PQ_UPGRADE_AUTHORITY]),
    pqMultisigAuthority,
    u64le(emergencyTimelockSlots),
    seedPokosRecoveryHash,
  ]);
  return {
    programId,
    accounts: [
      { pubkey: configAccount, isSigner: false, isWritable: true },
      { pubkey: authority, isSigner: true, isWritable: false },
    ],
    data,
  };
}

/**
 * Tag 6 (`UploadStarkHeaderChunk`): Split `1,312B` DEEP-ALI STARK header into 2 MTU-safe chunks (`658B` data each).
 */
export function buildUploadStarkHeaderChunkIxs({
  programId,
  pool,
  starkBuffer,
  owner,
  encodedHeader,
}) {
  assertBytes(encodedHeader, STARK_HEADER_BYTES, "encodedHeader");
  const ixs = [];
  for (let chunkIdx = 0; chunkIdx < STARK_HEADER_CHUNKS; chunkIdx += 1) {
    const start = chunkIdx * STARK_HEADER_CHUNK_BYTES;
    const slice = encodedHeader.subarray(start, start + STARK_HEADER_CHUNK_BYTES);
    const data = concatBytes([
      new Uint8Array([IX_TAG.UPLOAD_STARK_HEADER_CHUNK, chunkIdx]),
      slice,
    ]);
    assertMtuSafe(data, `UploadStarkHeaderChunk[${chunkIdx}]`);
    ixs.push({
      programId,
      accounts: [
        { pubkey: pool, isSigner: false, isWritable: false },
        { pubkey: starkBuffer, isSigner: false, isWritable: true },
        { pubkey: owner, isSigner: true, isWritable: false },
      ],
      data,
    });
  }
  return ixs;
}

/**
 * Tag 7 (`UploadStarkQueryChunk`): Split `3,760B` FRI query opening into 5 MTU-safe chunks (`<= 771B` data each).
 */
export function buildUploadStarkQueryChunkIxs({
  programId,
  starkBuffer,
  owner,
  queryIdx,
  encodedQuery,
}) {
  assertBytes(encodedQuery, STARK_QUERY_BYTES, "encodedQuery");
  if (queryIdx < 0 || queryIdx >= 28) {
    throw new Error(`queryIdx must be in 0..27, got ${queryIdx}`);
  }
  const ixs = [];
  for (let chunkIdx = 0; chunkIdx < STARK_QUERY_CHUNKS; chunkIdx += 1) {
    const start = chunkIdx * STARK_QUERY_CHUNK_BYTES;
    const end = Math.min(start + STARK_QUERY_CHUNK_BYTES, STARK_QUERY_BYTES);
    const slice = encodedQuery.subarray(start, end);
    const data = concatBytes([
      new Uint8Array([IX_TAG.UPLOAD_STARK_QUERY_CHUNK, queryIdx, chunkIdx]),
      slice,
    ]);
    assertMtuSafe(data, `UploadStarkQueryChunk[${queryIdx}][${chunkIdx}]`);
    ixs.push({
      programId,
      accounts: [
        { pubkey: starkBuffer, isSigner: false, isWritable: true },
        { pubkey: owner, isSigner: true, isWritable: false },
      ],
      data,
    });
  }
  return ixs;
}

/**
 * Tag 8 (`FinalizeStarkPrivateSpend`): Finalize unlinkable private spend after WOTS+ + 28/28 FRI-STARK queries.
 */
export function buildFinalizeStarkPrivateSpendIx({
  programId,
  pool,
  wotsBuffer,
  starkBuffer,
  nullifierAccount,
  vault = null,
  recipient = null,
  relayer = null,
  slot,
}) {
  const data = concatBytes([
    new Uint8Array([IX_TAG.FINALIZE_STARK_PRIVATE_SPEND]),
    u64le(slot),
  ]);
  const accounts = [
    { pubkey: pool, isSigner: false, isWritable: true },
    { pubkey: wotsBuffer, isSigner: false, isWritable: true },
    { pubkey: starkBuffer, isSigner: false, isWritable: true },
    { pubkey: nullifierAccount, isSigner: false, isWritable: true },
  ];
  if (vault && recipient) {
    accounts.push(
      { pubkey: vault, isSigner: false, isWritable: true },
      { pubkey: recipient, isSigner: false, isWritable: true },
    );
    if (relayer) {
      accounts.push({ pubkey: relayer, isSigner: false, isWritable: true });
    }
  }
  return { programId, accounts, data };
}

/**
 * Decode zero-copy `PqPrivacyRingPool` account bytes (`3,456` bytes).
 */
export function decodePoolAccount(raw) {
  if (!(raw instanceof Uint8Array) || raw.length < ACCOUNT_SIZES.POOL) {
    throw new Error(`Pool account too small: expected >= ${ACCOUNT_SIZES.POOL} bytes`);
  }
  const disc = new TextDecoder().decode(raw.subarray(0, 8));
  if (disc !== DISCRIMINATORS.POOL) {
    throw new Error(`Invalid pool discriminator: ${disc}`);
  }
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const authority = raw.slice(8, 40);
  const mint = raw.slice(40, 72);
  const vault = raw.slice(72, 104);
  const nextLeafIndex = dv.getUint32(104, true);
  const currentRootIndex = raw[108];
  const p2CurrentRootIndex = raw[109];
  const bump = raw[110];
  const p2NextLeafIndex = dv.getUint32(112, true);
  const totalShieldedBalance = dv.getBigUint64(120, true);

  let off = 128;
  const roots = [];
  for (let i = 0; i < ROOT_HISTORY_SIZE; i += 1) {
    roots.push(raw.slice(off, off + 32));
    off += 32;
  }
  const frontier = [];
  for (let i = 0; i < TREE_DEPTH; i += 1) {
    frontier.push(raw.slice(off, off + 32));
    off += 32;
  }
  const p2Roots = [];
  for (let i = 0; i < ROOT_HISTORY_SIZE; i += 1) {
    p2Roots.push(raw.slice(off, off + 32));
    off += 32;
  }
  const p2Frontier = [];
  for (let i = 0; i < TREE_DEPTH; i += 1) {
    p2Frontier.push(raw.slice(off, off + 32));
    off += 32;
  }

  return {
    discriminator: disc,
    authority,
    mint,
    vault,
    nextLeafIndex,
    currentRootIndex,
    p2CurrentRootIndex,
    bump,
    p2NextLeafIndex,
    totalShieldedBalance,
    currentRoot: roots[currentRootIndex],
    currentP2Root: p2Roots[p2CurrentRootIndex],
    roots,
    frontier,
    p2Roots,
    p2Frontier,
  };
}

/**
 * Decode zero-copy `WotsVerificationBuffer` account bytes (`2,288` bytes).
 */
export function decodeWotsBufferAccount(raw) {
  if (!(raw instanceof Uint8Array) || raw.length < ACCOUNT_SIZES.WOTS_BUFFER) {
    throw new Error(`WOTS buffer too small: expected >= ${ACCOUNT_SIZES.WOTS_BUFFER} bytes`);
  }
  const disc = new TextDecoder().decode(raw.subarray(0, 8));
  if (disc !== DISCRIMINATORS.WOTS_BUF) {
    throw new Error(`Invalid WOTS buffer discriminator: ${disc}`);
  }
  const owner = raw.slice(8, 40);
  const pkSeed = raw.slice(40, 72);
  const msgHash = raw.slice(72, 104);
  const expectedPkHash = raw.slice(104, 136);
  const chunksMask = raw[136];
  const verified = raw[137] === 1;
  return {
    discriminator: disc,
    owner,
    pkSeed,
    msgHash,
    expectedPkHash,
    chunksMask,
    isComplete: chunksMask === 0b111,
    verified,
  };
}

/**
 * Decode zero-copy `SpentNullifier` account bytes (`56` bytes).
 */
export function decodeNullifierAccount(raw) {
  if (!(raw instanceof Uint8Array) || raw.length < ACCOUNT_SIZES.SPENT_NULLIFIER) {
    throw new Error(`Nullifier account too small: expected >= ${ACCOUNT_SIZES.SPENT_NULLIFIER} bytes`);
  }
  const disc = new TextDecoder().decode(raw.subarray(0, 8));
  if (disc !== DISCRIMINATORS.NULLIFIER) {
    throw new Error(`Invalid nullifier discriminator: ${disc}`);
  }
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  return {
    discriminator: disc,
    nullifier: raw.slice(8, 40),
    spentSlot: dv.getBigUint64(40, true),
    spent: raw[48] === 1,
  };
}

/**
 * Decode zero-copy `PqUpgradeAuthorityConfig` account bytes (`112` bytes).
 */
export function decodeUpgradeConfigAccount(raw) {
  if (!(raw instanceof Uint8Array) || raw.length < ACCOUNT_SIZES.UPGRADE_CONFIG) {
    throw new Error(`Upgrade config too small: expected >= ${ACCOUNT_SIZES.UPGRADE_CONFIG} bytes`);
  }
  const disc = new TextDecoder().decode(raw.subarray(0, 8));
  if (disc !== DISCRIMINATORS.UPGRADE_CFG) {
    throw new Error(`Invalid upgrade config discriminator: ${disc}`);
  }
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  return {
    discriminator: disc,
    programId: raw.slice(8, 40),
    pqMultisigAuthority: raw.slice(40, 72),
    emergencyTimelockSlots: dv.getBigUint64(72, true),
    seedPokosRecoveryHash: raw.slice(80, 112),
  };
}
