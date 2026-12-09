/**
 * Zero-dependency Solana JSON-RPC End-to-End Runner for PQ Privacy Rings.
 *
 * Works identically against:
 *   - Local Agave validator: `RPC_URL=http://127.0.0.1:8899 PROGRAM_ID=<ID> node examples/pq-devnet-runner/index.mjs`
 *   - Solana Devnet:         `RPC_URL=https://api.devnet.solana.com PROGRAM_ID=<ID> PAYER_KEYPAIR=~/.config/solana/id.json node examples/pq-devnet-runner/index.mjs`
 *
 * Uses ONLY Node 20 built-ins (`node:crypto`, `fetch`) + `@tesserae/pq-privacy-rings-sdk`.
 */

import assert from "node:assert/strict";
import { createPrivateKey, generateKeyPairSync, sign } from "node:crypto";
import fs from "node:fs";
import {
  ACCOUNT_SIZES,
  buildInitPoolIx,
  decodeNullifierAccount,
  decodePoolAccount,
  decodeUpgradeConfigAccount,
  decodeWotsBufferAccount,
  fetchPoolState,
  PqPrivacyRingClient,
  randomBytes32,
  verifyPokosCommitment,
} from "../../sdk/src/index.mjs";

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = new Map([...B58_ALPHABET].map((c, i) => [c, BigInt(i)]));

function base58Encode(bytes) {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros += 1;
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = "";
  while (n > 0n) {
    out = B58_ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  return "1".repeat(zeros) + out;
}

function base58Decode(str) {
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") zeros += 1;
  let n = 0n;
  for (const ch of str) {
    const v = B58_MAP.get(ch);
    if (v === undefined) throw new Error(`Invalid base58 char: ${ch}`);
    n = n * 58n + v;
  }
  const bytes = [];
  while (n > 0n) {
    bytes.push(Number(n & 0xffn));
    n >>= 8n;
  }
  bytes.reverse();
  const out = new Uint8Array(zeros + bytes.length);
  out.set(bytes, zeros);
  return out;
}

// Wrap a 32-byte Ed25519 seed into PKCS#8 DER for node:crypto
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

function keypairFromSeed32(seed32) {
  const privKey = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seed32)]),
    format: "der",
    type: "pkcs8",
  });
  const spki = privKey.asymmetricKeyType === "ed25519"
    ? (() => {
        const pubObj = createPrivateKey({
          key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seed32)]),
          format: "der",
          type: "pkcs8",
        });
        return pubObj;
      })()
    : privKey;
  void spki;
  // Derive public key via JWK export (standard Node 20 API)
  const jwk = privKey.export({ format: "jwk" });
  const pubBytes = new Uint8Array(Buffer.from(jwk.x, "base64url"));
  return {
    privKey,
    pubBytes,
    pubkey: base58Encode(pubBytes),
    signMsg(msg) {
      return new Uint8Array(sign(null, Buffer.from(msg), privKey));
    },
  };
}

function newKeypair() {
  const { privateKey } = generateKeyPairSync("ed25519");
  const jwk = privateKey.export({ format: "jwk" });
  const seed = new Uint8Array(Buffer.from(jwk.d, "base64url"));
  return keypairFromSeed32(seed);
}

function loadSolanaCliKeypair(filePath) {
  const arr = JSON.parse(fs.readFileSync(filePath, "utf8"));
  return keypairFromSeed32(new Uint8Array(arr.slice(0, 32)));
}

function encodeShortVec(len) {
  const out = [];
  let rem = len;
  while (true) {
    let elem = rem & 0x7f;
    rem >>= 7;
    if (rem === 0) {
      out.push(elem);
      break;
    }
    out.push(elem | 0x80);
  }
  return new Uint8Array(out);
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

const SYSTEM_PROGRAM = "11111111111111111111111111111111";
const COMPUTE_BUDGET_PROGRAM = "ComputeBudget111111111111111111111111111111";

function setComputeUnitLimitIx(units) {
  const data = new Uint8Array(5);
  data[0] = 2; // SetComputeUnitLimit
  new DataView(data.buffer).setUint32(1, units, true);
  return { programId: COMPUTE_BUDGET_PROGRAM, accounts: [], data };
}

function createAccountIx({ from, newAccount, lamports, space, owner }) {
  const data = new Uint8Array(4 + 8 + 8 + 32);
  const dv = new DataView(data.buffer);
  dv.setUint32(0, 0, true); // SystemInstruction::CreateAccount
  dv.setBigUint64(4, BigInt(lamports), true);
  dv.setBigUint64(12, BigInt(space), true);
  data.set(base58Decode(owner), 20);
  return {
    programId: SYSTEM_PROGRAM,
    accounts: [
      { pubkey: from, isSigner: true, isWritable: true },
      { pubkey: newAccount, isSigner: true, isWritable: true },
    ],
    data,
  };
}

/**
 * Compile and sign a legacy Solana transaction from framework-agnostic SDK instruction specs.
 */
function buildSignedLegacyTx(instructions, payerKp, extraSigners, recentBlockhashB58) {
  const keyMap = new Map();
  const upsert = (pubkey, isSigner, isWritable) => {
    const cur = keyMap.get(pubkey);
    if (!cur) {
      keyMap.set(pubkey, { pubkey, isSigner, isWritable });
    } else {
      cur.isSigner = cur.isSigner || isSigner;
      cur.isWritable = cur.isWritable || isWritable;
    }
  };
  upsert(payerKp.pubkey, true, true);
  for (const ix of instructions) {
    for (const a of ix.accounts) upsert(a.pubkey, a.isSigner, a.isWritable);
    upsert(ix.programId, false, false);
  }

  const allKeys = [...keyMap.values()];
  const rank = (k) => {
    if (k.pubkey === payerKp.pubkey) return 0;
    if (k.isSigner && k.isWritable) return 1;
    if (k.isSigner && !k.isWritable) return 2;
    if (!k.isSigner && k.isWritable) return 3;
    return 4;
  };
  allKeys.sort((a, b) => rank(a) - rank(b));

  const numRequiredSignatures = allKeys.filter((k) => k.isSigner).length;
  const numReadonlySigned = allKeys.filter((k) => k.isSigner && !k.isWritable).length;
  const numReadonlyUnsigned = allKeys.filter((k) => !k.isSigner && !k.isWritable).length;
  const idxOf = new Map(allKeys.map((k, i) => [k.pubkey, i]));

  const compiledIxs = instructions.map((ix) => {
    const progIdx = idxOf.get(ix.programId);
    const acctIdxs = new Uint8Array(ix.accounts.map((a) => idxOf.get(a.pubkey)));
    return concatBytes([
      new Uint8Array([progIdx]),
      encodeShortVec(acctIdxs.length),
      acctIdxs,
      encodeShortVec(ix.data.length),
      ix.data,
    ]);
  });

  const message = concatBytes([
    new Uint8Array([numRequiredSignatures, numReadonlySigned, numReadonlyUnsigned]),
    encodeShortVec(allKeys.length),
    ...allKeys.map((k) => base58Decode(k.pubkey)),
    base58Decode(recentBlockhashB58),
    encodeShortVec(compiledIxs.length),
    ...compiledIxs,
  ]);

  const signerByPub = new Map([[payerKp.pubkey, payerKp]]);
  for (const s of extraSigners) signerByPub.set(s.pubkey, s);

  const sigs = [];
  for (let i = 0; i < numRequiredSignatures; i += 1) {
    const pk = allKeys[i].pubkey;
    const kp = signerByPub.get(pk);
    if (!kp) throw new Error(`Missing signer keypair for ${pk}`);
    sigs.push(kp.signMsg(message));
  }

  return concatBytes([encodeShortVec(sigs.length), ...sigs, message]);
}

async function rpc(url, method, params = [], attempt = 0) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (res.status === 429 && attempt < 6) {
    await new Promise((r) => setTimeout(r, 1200 * (attempt + 1)));
    return rpc(url, method, params, attempt + 1);
  }
  const json = await res.json();
  if (json.error) {
    if (json.error.code === 429 && attempt < 6) {
      await new Promise((r) => setTimeout(r, 1500 * (attempt + 1)));
      return rpc(url, method, params, attempt + 1);
    }
    const err = new Error(`RPC ${method} error: ${json.error.message}`);
    err.rpcError = json.error;
    throw err;
  }
  return json.result;
}

async function confirmSig(rpcUrl, sig, timeoutMs = 60_000) {
  const isRemote = !rpcUrl.includes("127.0.0.1") && !rpcUrl.includes("localhost");
  const pollMs = isRemote ? 1600 : 400;
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    await new Promise((r) => setTimeout(r, pollMs));
    const st = await rpc(rpcUrl, "getSignatureStatuses", [[sig], { searchTransactionHistory: true }]);
    const info = st?.value?.[0];
    if (info) {
      if (info.err) {
        const err = new Error(`Tx ${sig} failed on-chain: ${JSON.stringify(info.err)}`);
        err.txErr = info.err;
        throw err;
      }
      if (info.confirmationStatus === "confirmed" || info.confirmationStatus === "finalized") {
        const tx = await rpc(rpcUrl, "getTransaction", [
          sig,
          { encoding: "json", commitment: "confirmed", maxSupportedTransactionVersion: 0 },
        ]);
        return { sig, cus: tx?.meta?.computeUnitsConsumed ?? null, slot: tx?.slot ?? info.slot };
      }
    }
  }
  throw new Error(`Timed out confirming ${sig}`);
}

async function sendAndConfirm(rpcUrl, ixs, payer, extraSigners = [], cuLimit = 200_000) {
  const finalIxs = cuLimit > 200_000 ? [setComputeUnitLimitIx(cuLimit), ...ixs] : ixs;
  const bh = (await rpc(rpcUrl, "getLatestBlockhash", [{ commitment: "confirmed" }])).value.blockhash;
  const raw = buildSignedLegacyTx(finalIxs, payer, extraSigners, bh);
  const sig = await rpc(rpcUrl, "sendTransaction", [
    Buffer.from(raw).toString("base64"),
    { encoding: "base64", preflightCommitment: "confirmed" },
  ]);
  return confirmSig(rpcUrl, sig);
}

async function main() {
  const rpcUrl = process.env.RPC_URL || "http://127.0.0.1:8899";
  const programId = process.env.PROGRAM_ID;
  if (!programId) {
    throw new Error("Set PROGRAM_ID=<deployed_program_pubkey_base58>");
  }
  const isDevnet = rpcUrl.includes("devnet");
  const link = (sig) =>
    isDevnet ? `https://explorer.solana.com/tx/${sig}?cluster=devnet` : sig;

  const payer = process.env.PAYER_KEYPAIR
    ? loadSolanaCliKeypair(process.env.PAYER_KEYPAIR)
    : newKeypair();

  console.log(`RPC URL    : ${rpcUrl}`);
  console.log(`Program ID : ${programId}`);
  console.log(`Payer      : ${payer.pubkey}`);

  const bal = (await rpc(rpcUrl, "getBalance", [payer.pubkey, { commitment: "confirmed" }])).value;
  if (bal < 1_000_000_000) {
    console.log("Requesting 2 SOL airdrop for payer...");
    const airSig = await rpc(rpcUrl, "requestAirdrop", [payer.pubkey, 2_000_000_000]);
    await confirmSig(rpcUrl, airSig);
  }

  // Allocate state accounts owned by our Pinocchio program
  const poolKp = newKeypair();
  const vaultKp = newKeypair();
  const wotsBufKp = newKeypair();
  const nfKp = newKeypair();
  const migNfKp = newKeypair();
  const upgCfgKp = newKeypair();
  const mintKp = newKeypair();
  const recipientKp = newKeypair();
  const relayerKp = newKeypair();

  const rentFor = async (space) =>
    rpc(rpcUrl, "getMinimumBalanceForRentExemption", [space]);

  const [rPool, rVault, rWots, rNf, rCfg] = await Promise.all([
    rentFor(ACCOUNT_SIZES.POOL),
    rentFor(0),
    rentFor(ACCOUNT_SIZES.WOTS_BUFFER),
    rentFor(ACCOUNT_SIZES.SPENT_NULLIFIER),
    rentFor(ACCOUNT_SIZES.UPGRADE_CONFIG),
  ]);

  // Create accounts + InitPool in clean batches
  await sendAndConfirm(
    rpcUrl,
    [
      createAccountIx({ from: payer.pubkey, newAccount: poolKp.pubkey, lamports: rPool, space: ACCOUNT_SIZES.POOL, owner: programId }),
      createAccountIx({ from: payer.pubkey, newAccount: vaultKp.pubkey, lamports: rVault + 10_000_000, space: 0, owner: programId }),
      createAccountIx({ from: payer.pubkey, newAccount: wotsBufKp.pubkey, lamports: rWots, space: ACCOUNT_SIZES.WOTS_BUFFER, owner: programId }),
      createAccountIx({ from: payer.pubkey, newAccount: nfKp.pubkey, lamports: rNf, space: ACCOUNT_SIZES.SPENT_NULLIFIER, owner: programId }),
      createAccountIx({ from: payer.pubkey, newAccount: migNfKp.pubkey, lamports: rNf, space: ACCOUNT_SIZES.SPENT_NULLIFIER, owner: programId }),
      createAccountIx({ from: payer.pubkey, newAccount: upgCfgKp.pubkey, lamports: rCfg, space: ACCOUNT_SIZES.UPGRADE_CONFIG, owner: programId }),
    ],
    payer,
    [poolKp, vaultKp, wotsBufKp, nfKp, migNfKp, upgCfgKp],
  );

  // 1. Tag 0: InitPool
  const initRes = await sendAndConfirm(
    rpcUrl,
    [buildInitPoolIx({ programId, pool: poolKp.pubkey, authority: payer.pubkey, mint: mintKp.pubkey, vault: vaultKp.pubkey, bump: 254 })],
    payer,
  );
  console.log(`[Tag 0] InitPool                : ${String(initRes.cus).padStart(7)} CUs | ${link(initRes.sig)}`);

  // 2. Tag 1: PqShieldDeposit (real SOL deposit CPI into vault!)
  const client = new PqPrivacyRingClient({
    programId,
    pool: poolKp.pubkey,
    poolBytes: poolKp.pubBytes,
    mintBytes: mintKp.pubBytes,
    vault: vaultKp.pubkey,
    systemProgram: SYSTEM_PROGRAM,
  });
  const dep = client.prepareShieldDeposit({ depositor: payer.pubkey, amount: 10_000_000n });
  const depRes = await sendAndConfirm(rpcUrl, [dep.instruction], payer, [], 1_000_000);
  console.log(`[Tag 1] PqShieldDeposit         : ${String(depRes.cus).padStart(7)} CUs | ${link(depRes.sig)}`);

  const poolAfterDep = await fetchPoolState(rpcUrl, poolKp.pubkey);
  assert.equal(poolAfterDep.nextLeafIndex, 1);
  assert.equal(poolAfterDep.totalShieldedBalance, 10_000_000n);

  // 3. Tag 2: UploadWotsChunk x3 + Tag 3: FinalizeWotsSpend (real SOL payout!)
  const spendPlan = client.prepareWotsSpendPlan({
    note: dep.note,
    owner: payer.pubkey,
    wotsBuffer: wotsBufKp.pubkey,
    nullifierAccount: nfKp.pubkey,
    recipient: recipientKp.pubkey,
    recipientBytes: recipientKp.pubBytes,
    relayer: relayerKp.pubkey,
    relayerBytes: relayerKp.pubBytes,
    out1Amount: 3_500_000n,
    out2Amount: 2_000_000n,
    withdrawAmount: 3_500_000n,
    relayerFee: 1_000_000n, // >= 890,880 rent-exempt minimum for a fresh Solana account
    spentSlot: BigInt(depRes.slot),
    expirySlot: BigInt(depRes.slot) + 500n,
  });

  let wotsTotalCus = 0;
  for (let c = 0; c < spendPlan.uploadIxs.length; c += 1) {
    const r = await sendAndConfirm(rpcUrl, [spendPlan.uploadIxs[c]], payer);
    wotsTotalCus += r.cus ?? 0;
    console.log(`[Tag 2] UploadWotsChunk #${c}      : ${String(r.cus).padStart(7)} CUs | ${link(r.sig)}`);
  }

  const wotsInfo = await rpc(rpcUrl, "getAccountInfo", [wotsBufKp.pubkey, { encoding: "base64", commitment: "confirmed" }]);
  const decodedWots = decodeWotsBufferAccount(new Uint8Array(Buffer.from(wotsInfo.value.data[0], "base64")));
  assert.equal(decodedWots.isComplete, true);

  const finRes = await sendAndConfirm(rpcUrl, [spendPlan.finalizeIx], payer);
  wotsTotalCus += finRes.cus ?? 0;
  console.log(`[Tag 3] FinalizeWotsSpend       : ${String(finRes.cus).padStart(7)} CUs | ${link(finRes.sig)} (total WOTS+ = ${wotsTotalCus} CUs)`);

  // Verify real on-chain SOL payout + burned nullifier + updated pool state!
  const recipBal = (await rpc(rpcUrl, "getBalance", [recipientKp.pubkey, { commitment: "confirmed" }])).value;
  const relayerBal = (await rpc(rpcUrl, "getBalance", [relayerKp.pubkey, { commitment: "confirmed" }])).value;
  assert.equal(recipBal, 3_500_000);
  assert.equal(relayerBal, 1_000_000);
  const nfInfo = await rpc(rpcUrl, "getAccountInfo", [nfKp.pubkey, { encoding: "base64", commitment: "confirmed" }]);
  const decodedNf = decodeNullifierAccount(new Uint8Array(Buffer.from(nfInfo.value.data[0], "base64")));
  assert.equal(decodedNf.spent, true);

  // 4. Live Replay Attack Verification over RPC (must reject with Custom 0x6006!)
  let replayRejected = false;
  try {
    await sendAndConfirm(rpcUrl, [spendPlan.finalizeIx], payer);
  } catch (e) {
    const msg = JSON.stringify(e.rpcError || e.txErr || e.message);
    assert.ok(msg.includes("24582") || msg.includes("0x6006"), `Expected Custom(24582/0x6006), got ${msg}`);
    replayRejected = true;
    console.log(`[ATK  ] Nullifier Replay Attack : REJECTED on-chain with Custom(0x6006 / 24582) NullifierAlreadySpent`);
  }
  assert.equal(replayRejected, true);

  // 5. Tag 4: MigrateClassicalToPq + Tag 5: SetPqUpgradeAuthority (Ed25519-PoKoS)
  const classicalSeed = randomBytes32();
  const mig = client.prepareClassicalToPqMigration({
    migrator: payer.pubkey,
    classicalNullifierAccount: migNfKp.pubkey,
    classicalNullifier: randomBytes32(),
    classicalSeed,
    amount: 5_000_000n,
    slot: BigInt(finRes.slot),
  });
  assert.equal(verifyPokosCommitment(classicalSeed, mig.migratedNote.keypair.pkHash, mig.pokosCommitment), true);
  const migRes = await sendAndConfirm(rpcUrl, [mig.instruction], payer, [], 1_000_000);
  console.log(`[Tag 4] MigrateClassicalToPq    : ${String(migRes.cus).padStart(7)} CUs | ${link(migRes.sig)}`);

  const upg = client.prepareUpgradeAuthorityRotation({
    configAccount: upgCfgKp.pubkey,
    authority: payer.pubkey,
    pqMultisigAuthority: randomBytes32(),
    emergencyTimelockSlots: 432_000n,
    classicalSeed,
    recoveryPqPkHash: mig.migratedNote.keypair.pkHash,
  });
  const upgRes = await sendAndConfirm(rpcUrl, [upg.instruction], payer);
  console.log(`[Tag 5] SetPqUpgradeAuthority   : ${String(upgRes.cus).padStart(7)} CUs | ${link(upgRes.sig)}`);

  const cfgInfo = await rpc(rpcUrl, "getAccountInfo", [upgCfgKp.pubkey, { encoding: "base64", commitment: "confirmed" }]);
  const decodedCfg = decodeUpgradeConfigAccount(new Uint8Array(Buffer.from(cfgInfo.value.data[0], "base64")));
  assert.equal(decodedCfg.emergencyTimelockSlots, 432_000n);

  const finalPool = decodePoolAccount(
    new Uint8Array(
      Buffer.from(
        (await rpc(rpcUrl, "getAccountInfo", [poolKp.pubkey, { encoding: "base64", commitment: "confirmed" }])).value.data[0],
        "base64",
      ),
    ),
  );
  assert.equal(finalPool.totalShieldedBalance, 10_500_000n); // 10M - 4.5M + 5M migrated
  console.log(`\nLIVE SOLANA RPC E2E PASSED! Final shielded pool = ${finalPool.totalShieldedBalance} lamports, leaves = ${finalPool.nextLeafIndex}, recipient paid = ${recipBal} lamports.`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
