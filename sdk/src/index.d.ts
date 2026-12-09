export * from "./wots.d.ts";

export interface AccountMetaSpec {
  pubkey: unknown;
  isSigner: boolean;
  isWritable: boolean;
}

export interface InstructionSpec {
  programId: unknown;
  accounts: AccountMetaSpec[];
  data: Uint8Array;
}

export const IX_TAG: {
  readonly INIT_POOL: 0;
  readonly SHIELD_DEPOSIT: 1;
  readonly UPLOAD_WOTS_CHUNK: 2;
  readonly FINALIZE_WOTS_SPEND: 3;
  readonly MIGRATE_CLASSICAL_TO_PQ: 4;
  readonly SET_PQ_UPGRADE_AUTHORITY: 5;
  readonly UPLOAD_STARK_HEADER_CHUNK: 6;
  readonly UPLOAD_STARK_QUERY_CHUNK: 7;
  readonly FINALIZE_STARK_PRIVATE_SPEND: 8;
};

export const PQ_RING_ERROR: Readonly<Record<number, string>>;
export const DISCRIMINATORS: {
  readonly POOL: "PQPOOL01";
  readonly WOTS_BUF: "PQWBUF01";
  readonly STARK_BUF: "PQSTKB01";
  readonly NULLIFIER: "PQNULL01";
  readonly UPGRADE_CFG: "PQUPGR01";
};
export const ACCOUNT_SIZES: {
  readonly POOL: 3456;
  readonly WOTS_BUFFER: 2288;
  readonly SPENT_NULLIFIER: 56;
  readonly UPGRADE_CONFIG: 112;
};

export const SOLANA_LEGACY_MTU_BYTES: 1232;
export const MAX_SAFE_IX_DATA_BYTES: 960;
export const STARK_HEADER_BYTES: 1312;
export const STARK_HEADER_CHUNK_BYTES: 656;
export const STARK_HEADER_CHUNKS: 2;
export const STARK_QUERY_BYTES: 3760;
export const STARK_QUERY_CHUNK_BYTES: 768;
export const STARK_QUERY_CHUNKS: 5;

export function randomBytes32(): Uint8Array;
export function ctEq32(a: Uint8Array, b: Uint8Array): boolean;
export function computePokosCommitment(classicalSeed: Uint8Array, recoveryPqPkHash: Uint8Array): Uint8Array;
export function verifyPokosCommitment(classicalSeed: Uint8Array, recoveryPqPkHash: Uint8Array, expectedCommitment: Uint8Array): boolean;
export function verifyMerklePath(leaf: Uint8Array, leafIndex: number, siblings: Uint8Array[], expectedRoot: Uint8Array): boolean;

export function buildInitPoolIx(params: {
  programId: unknown;
  pool: unknown;
  authority: unknown;
  mint: unknown;
  vault: unknown;
  bump?: number;
}): InstructionSpec;

export function buildShieldDepositIx(params: {
  programId: unknown;
  pool: unknown;
  depositor: unknown;
  vault?: unknown | null;
  systemProgram?: unknown | null;
  amount: bigint | number;
  pkHash: Uint8Array;
  rho: Uint8Array;
}): InstructionSpec;

export function buildUploadWotsChunkIxs(params: {
  programId: unknown;
  wotsBuffer: unknown;
  owner: unknown;
  pkSeed: Uint8Array;
  msgHash: Uint8Array;
  expectedPkHash: Uint8Array;
  signature: { chains: Uint8Array[] };
}): InstructionSpec[];

export function buildFinalizeWotsSpendIx(params: {
  programId: unknown;
  pool: unknown;
  wotsBuffer: unknown;
  nullifierAccount: unknown;
  vault?: unknown | null;
  recipient?: unknown | null;
  relayer?: unknown | null;
  root: Uint8Array;
  nullifier: Uint8Array;
  spentSlot: bigint | number;
  inAmount: bigint | number;
  inRho: Uint8Array;
  leafIndex: number;
  merkleSiblings: Uint8Array[];
  out1: { amount: bigint | number; pkHash: Uint8Array; rho: Uint8Array };
  out2: { amount: bigint | number; pkHash: Uint8Array; rho: Uint8Array };
  withdrawAmount: bigint | number;
  relayerFee?: bigint | number;
}): InstructionSpec;

export function buildMigrateClassicalToPqIx(params: {
  programId: unknown;
  pool: unknown;
  classicalNullifierAccount: unknown;
  migrator: unknown;
  classicalNullifier: Uint8Array;
  amount: bigint | number;
  newPqPkHash: Uint8Array;
  newRho: Uint8Array;
  slot: bigint | number;
}): InstructionSpec;

export function buildSetPqUpgradeAuthorityIx(params: {
  programId: unknown;
  configAccount: unknown;
  authority: unknown;
  pqMultisigAuthority: Uint8Array;
  emergencyTimelockSlots: bigint | number;
  seedPokosRecoveryHash: Uint8Array;
}): InstructionSpec;

export function buildUploadStarkHeaderChunkIxs(params: {
  programId: unknown;
  pool: unknown;
  starkBuffer: unknown;
  owner: unknown;
  encodedHeader: Uint8Array;
}): InstructionSpec[];

export function buildUploadStarkQueryChunkIxs(params: {
  programId: unknown;
  starkBuffer: unknown;
  owner: unknown;
  queryIdx: number;
  encodedQuery: Uint8Array;
}): InstructionSpec[];

export function buildFinalizeStarkPrivateSpendIx(params: {
  programId: unknown;
  pool: unknown;
  wotsBuffer: unknown;
  starkBuffer: unknown;
  nullifierAccount: unknown;
  vault?: unknown | null;
  recipient?: unknown | null;
  relayer?: unknown | null;
  slot: bigint | number;
}): InstructionSpec;

export function decodePoolAccount(raw: Uint8Array): {
  discriminator: string;
  authority: Uint8Array;
  mint: Uint8Array;
  vault: Uint8Array;
  nextLeafIndex: number;
  currentRootIndex: number;
  p2CurrentRootIndex: number;
  bump: number;
  p2NextLeafIndex: number;
  totalShieldedBalance: bigint;
  currentRoot: Uint8Array;
  currentP2Root: Uint8Array;
  roots: Uint8Array[];
  frontier: Uint8Array[];
  p2Roots: Uint8Array[];
  p2Frontier: Uint8Array[];
};

export function decodeWotsBufferAccount(raw: Uint8Array): {
  discriminator: string;
  owner: Uint8Array;
  pkSeed: Uint8Array;
  msgHash: Uint8Array;
  expectedPkHash: Uint8Array;
  chunksMask: number;
  isComplete: boolean;
  verified: boolean;
};

export function decodeNullifierAccount(raw: Uint8Array): {
  discriminator: string;
  nullifier: Uint8Array;
  spentSlot: bigint;
  spent: boolean;
};

export function decodeUpgradeConfigAccount(raw: Uint8Array): {
  discriminator: string;
  programId: Uint8Array;
  pqMultisigAuthority: Uint8Array;
  emergencyTimelockSlots: bigint;
  seedPokosRecoveryHash: Uint8Array;
};

export function toWeb3Instruction<TPubkey, TIx>(
  ix: InstructionSpec,
  PublicKeyCtor: new (v: unknown) => TPubkey,
  TransactionInstructionCtor: new (args: unknown) => TIx,
): TIx;

export function fetchPoolState(rpcUrl: string, poolPubkeyBase58: string): Promise<ReturnType<typeof decodePoolAccount> | null>;

export class PqPrivacyRingClient {
  constructor(config: {
    programId: unknown;
    pool: unknown;
    poolBytes: Uint8Array;
    mintBytes: Uint8Array;
    vault?: unknown | null;
    systemProgram?: unknown | null;
  });
  prepareShieldDeposit(params: {
    depositor: unknown;
    amount: bigint | number;
    skSeed?: Uint8Array;
    pkSeed?: Uint8Array;
    rho?: Uint8Array;
  }): {
    note: { amount: bigint; leafIndex: number; commitment: Uint8Array; rho: Uint8Array; keypair: import("./wots.d.ts").WotsKeypair };
    newRoot: Uint8Array;
    instruction: InstructionSpec;
  };
  prepareWotsSpendPlan(params: {
    note: { amount: bigint; leafIndex: number; commitment: Uint8Array; rho: Uint8Array; keypair: import("./wots.d.ts").WotsKeypair };
    owner: unknown;
    wotsBuffer: unknown;
    nullifierAccount: unknown;
    recipient: unknown;
    recipientBytes: Uint8Array;
    relayer?: unknown | null;
    relayerBytes?: Uint8Array;
    out1Amount?: bigint | number;
    out2Amount?: bigint | number;
    withdrawAmount?: bigint | number;
    relayerFee?: bigint | number;
    sealedNotesHash?: Uint8Array;
    spentSlot?: bigint | number;
    expirySlot?: bigint | number;
  }): {
    nullifier: Uint8Array;
    msgHash: Uint8Array;
    signature: import("./wots.d.ts").WotsSignature;
    uploadIxs: InstructionSpec[];
    finalizeIx: InstructionSpec;
    allInstructions: InstructionSpec[];
    outputNotes: Array<{ amount: bigint; keypair: import("./wots.d.ts").WotsKeypair; rho: Uint8Array; commitment: Uint8Array } | null>;
  };
  prepareClassicalToPqMigration(params: {
    migrator: unknown;
    classicalNullifierAccount: unknown;
    classicalNullifier: Uint8Array;
    classicalSeed?: Uint8Array | null;
    amount: bigint | number;
    slot?: bigint | number;
    skSeed?: Uint8Array;
    pkSeed?: Uint8Array;
    rho?: Uint8Array;
  }): {
    migratedNote: { amount: bigint; leafIndex: number; commitment: Uint8Array; rho: Uint8Array; keypair: import("./wots.d.ts").WotsKeypair };
    newRoot: Uint8Array;
    pokosCommitment: Uint8Array | null;
    instruction: InstructionSpec;
  };
  prepareUpgradeAuthorityRotation(params: {
    configAccount: unknown;
    authority: unknown;
    pqMultisigAuthority: Uint8Array;
    emergencyTimelockSlots: bigint | number;
    classicalSeed: Uint8Array;
    recoveryPqPkHash: Uint8Array;
  }): { seedPokosRecoveryHash: Uint8Array; instruction: InstructionSpec };
}
