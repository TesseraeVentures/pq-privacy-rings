export const WOTS_W: 16;
export const WOTS_MAX_STEP: 15;
export const WOTS_LEN1: 64;
export const WOTS_LEN2: 3;
export const WOTS_CHAINS: 67;
export const WOTS_CHUNK_RANGES: readonly [number, number][];
export const TREE_DEPTH: 20;
export const ROOT_HISTORY_SIZE: 32;

export interface WotsKeypair {
  skSeed: Uint8Array;
  pkSeed: Uint8Array;
  pkChains: Uint8Array[];
  pkHash: Uint8Array;
}

export interface WotsSignature {
  chains: Uint8Array[];
}

export interface SpendMessageParams {
  pool: Uint8Array;
  root: Uint8Array;
  nullifier: Uint8Array;
  outCommitment1: Uint8Array;
  outCommitment2: Uint8Array;
  recipient: Uint8Array;
  withdrawAmount: bigint | number;
  sealedNotesHash: Uint8Array;
  relayer: Uint8Array;
  relayerFee: bigint | number;
  expirySlot: bigint | number;
}

export function sha256v(slices: Uint8Array[]): Uint8Array;
export function computeDigits(msgHash: Uint8Array): Uint8Array;
export function wotsKeygen(skSeed: Uint8Array, pkSeed: Uint8Array): WotsKeypair;
export function wotsSign(skSeed: Uint8Array, pkSeed: Uint8Array, msgHash: Uint8Array): WotsSignature;
export function wotsVerify(pkSeed: Uint8Array, msgHash: Uint8Array, sig: WotsSignature, expectedPkHash: Uint8Array): boolean;
export function computeNoteCommitment(amount: bigint | number, assetMint: Uint8Array, pkHash: Uint8Array, rho: Uint8Array): Uint8Array;
export function computeNullifier(skSeed: Uint8Array, leafIndex: number): Uint8Array;
export function computeSpendMessageHash(params: SpendMessageParams): Uint8Array;
export function hashMerkleNode(left: Uint8Array, right: Uint8Array): Uint8Array;
export function zeroHashes(): Uint8Array[];

export class IncrementalMerkleTree {
  nextLeafIndex: number;
  currentRootIndex: number;
  roots: Uint8Array[];
  frontier: Uint8Array[];
  currentRoot(): Uint8Array;
  insert(leaf: Uint8Array): { leafIndex: number; root: Uint8Array };
}
