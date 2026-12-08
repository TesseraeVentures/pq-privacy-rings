import { createHash } from "node:crypto";

export const WOTS_W = 16;
export const WOTS_MAX_STEP = 15;
export const WOTS_LEN1 = 64;
export const WOTS_LEN2 = 3;
export const WOTS_CHAINS = 67;
export const WOTS_CHUNK_RANGES = [
  [0, 23],
  [23, 45],
  [45, 67],
];
export const TREE_DEPTH = 20;
export const ROOT_HISTORY_SIZE = 32;

const te = new TextEncoder();
const DOMAIN_WOTS_SK = te.encode("PQ_WOTS_SK_V1");
const DOMAIN_WOTS_CHAIN = te.encode("PQ_WOTS_CHAIN_V1");
const DOMAIN_WOTS_PK = te.encode("PQ_WOTS_PK_V1");
const DOMAIN_NOTE = te.encode("PQ_NOTE_V1");
const DOMAIN_NULLIFIER = te.encode("PQ_NF_V1");
const DOMAIN_MERKLE_NODE = te.encode("PQ_NODE_V1");
const DOMAIN_SPEND_MSG = te.encode("PQ_SPEND_V1");

/** @param {Uint8Array[]} slices @returns {Uint8Array} */
export function sha256v(slices) {
  const h = createHash("sha256");
  for (const s of slices) h.update(s);
  return new Uint8Array(h.digest());
}

/** @param {bigint | number} n @returns {Uint8Array} */
function u64le(n) {
  const buf = new ArrayBuffer(8);
  new DataView(buf).setBigUint64(0, BigInt(n), true);
  return new Uint8Array(buf);
}

/** @param {number} n @returns {Uint8Array} */
function u32le(n) {
  const buf = new ArrayBuffer(4);
  new DataView(buf).setUint32(0, n >>> 0, true);
  return new Uint8Array(buf);
}

/** @param {Uint8Array} msgHash @returns {Uint8Array} */
export function computeDigits(msgHash) {
  if (msgHash.length !== 32) throw new Error("msgHash must be 32 bytes");
  const digits = new Uint8Array(WOTS_CHAINS);
  let csum = 0;
  for (let i = 0; i < 32; i += 1) {
    const hi = msgHash[i] >> 4;
    const lo = msgHash[i] & 0x0f;
    digits[2 * i] = hi;
    digits[2 * i + 1] = lo;
    csum += (WOTS_MAX_STEP - hi) + (WOTS_MAX_STEP - lo);
  }
  digits[64] = (csum >> 8) & 0x0f;
  digits[65] = (csum >> 4) & 0x0f;
  digits[66] = csum & 0x0f;
  return digits;
}

/** @param {Uint8Array} pkSeed @param {number} chainIdx @param {number} startStep @param {number} steps @param {Uint8Array} input */
export function wotsChain(pkSeed, chainIdx, startStep, steps, input) {
  let acc = input;
  for (let s = 0; s < steps; s += 1) {
    acc = sha256v([DOMAIN_WOTS_CHAIN, pkSeed, new Uint8Array([chainIdx, startStep + s]), acc]);
  }
  return acc;
}

export function deriveSkElement(skSeed, pkSeed, chainIdx) {
  return sha256v([DOMAIN_WOTS_SK, skSeed, pkSeed, new Uint8Array([chainIdx])]);
}

export function wotsPkHash(pkSeed, pkChains) {
  const chunkDigests = WOTS_CHUNK_RANGES.map(([start, end], c) =>
    sha256v([new Uint8Array([c]), ...pkChains.slice(start, end)]),
  );
  return sha256v([DOMAIN_WOTS_PK, pkSeed, ...chunkDigests]);
}

export function wotsKeygen(skSeed, pkSeed) {
  const pkChains = [];
  for (let i = 0; i < WOTS_CHAINS; i += 1) {
    const sk = deriveSkElement(skSeed, pkSeed, i);
    pkChains.push(wotsChain(pkSeed, i, 0, WOTS_MAX_STEP, sk));
  }
  return { skSeed, pkSeed, pkChains, pkHash: wotsPkHash(pkSeed, pkChains) };
}

export function wotsSign(skSeed, pkSeed, msgHash) {
  const digits = computeDigits(msgHash);
  const chains = [];
  for (let i = 0; i < WOTS_CHAINS; i += 1) {
    const sk = deriveSkElement(skSeed, pkSeed, i);
    chains.push(wotsChain(pkSeed, i, 0, digits[i], sk));
  }
  return { chains };
}

export function wotsVerify(pkSeed, msgHash, sig, expectedPkHash) {
  const digits = computeDigits(msgHash);
  const recovered = [];
  for (let i = 0; i < WOTS_CHAINS; i += 1) {
    const d = digits[i];
    recovered.push(wotsChain(pkSeed, i, d, WOTS_MAX_STEP - d, sig.chains[i]));
  }
  const actual = wotsPkHash(pkSeed, recovered);
  return Buffer.compare(actual, expectedPkHash) === 0;
}

export function computeNoteCommitment(amount, assetMint, pkHash, rho) {
  return sha256v([DOMAIN_NOTE, u64le(amount), assetMint, pkHash, rho]);
}

export function computeNullifier(skSeed, leafIndex) {
  return sha256v([DOMAIN_NULLIFIER, skSeed, u32le(leafIndex)]);
}

export function computeSpendMessageHash({
  pool,
  root,
  nullifier,
  outCommitment1,
  outCommitment2,
  recipient,
  withdrawAmount,
  sealedNotesHash,
  relayer,
  relayerFee,
  expirySlot,
}) {
  return sha256v([
    DOMAIN_SPEND_MSG,
    pool,
    root,
    nullifier,
    outCommitment1,
    outCommitment2,
    recipient,
    u64le(withdrawAmount),
    sealedNotesHash,
    relayer,
    u64le(relayerFee),
    u64le(expirySlot),
  ]);
}

export function hashMerkleNode(left, right) {
  return sha256v([DOMAIN_MERKLE_NODE, left, right]);
}

export function zeroHashes() {
  const zeros = [new Uint8Array(32)];
  for (let lvl = 1; lvl < TREE_DEPTH; lvl += 1) {
    zeros.push(hashMerkleNode(zeros[lvl - 1], zeros[lvl - 1]));
  }
  return zeros;
}

export class IncrementalMerkleTree {
  constructor() {
    const zeros = zeroHashes();
    this.nextLeafIndex = 0;
    this.currentRootIndex = 0;
    this.roots = Array.from({ length: ROOT_HISTORY_SIZE }, () => new Uint8Array(32));
    this.roots[0] = hashMerkleNode(zeros[TREE_DEPTH - 1], zeros[TREE_DEPTH - 1]);
    this.frontier = Array.from({ length: TREE_DEPTH }, () => new Uint8Array(32));
  }

  currentRoot() {
    return this.roots[this.currentRootIndex];
  }

  insert(leaf) {
    const zeros = zeroHashes();
    const leafIndex = this.nextLeafIndex;
    let cur = leaf;
    let idx = leafIndex;
    for (let lvl = 0; lvl < TREE_DEPTH; lvl += 1) {
      if ((idx & 1) === 0) {
        this.frontier[lvl] = cur;
        cur = hashMerkleNode(cur, zeros[lvl]);
      } else {
        cur = hashMerkleNode(this.frontier[lvl], cur);
      }
      idx >>= 1;
    }
    this.nextLeafIndex = leafIndex + 1;
    this.currentRootIndex = (this.currentRootIndex + 1) % ROOT_HISTORY_SIZE;
    this.roots[this.currentRootIndex] = cur;
    return { leafIndex, root: cur };
  }
}
