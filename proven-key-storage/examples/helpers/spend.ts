/**
 * A spend from the shielded balance of a vault with the keys recovered from
 * its key record, through the SPR client. Devnet only, the client needs the
 * indexer and the prover behind a Helius URL.
 * `spendFromVault` gets the keys from `withRecordKeys` and destroys each key
 * holder it builds from them.
 */

import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";

import { type Secrets, withRecordKeys } from "@heliuslabs/proven-key-storage";
import { SOL_MINT, Wallet, syncWallet } from "@heliuslabs/spr";
import { LocalKeys, type SprClient } from "@heliuslabs/spr/client";
import { DepositAsset, depositInstruction, transactInstruction } from "@heliuslabs/spr/interface";
import { ShieldedAddress, ShieldedKeypair } from "@heliuslabs/spr/keypair";
import {
  AssetRegistry,
  ConfidentialTransfer,
  LocalShieldedKeys,
  ProofInputUtxo,
  encryptConfidentialTransfer,
} from "@heliuslabs/spr/transaction";
import type { Address, Instruction } from "@solana/kit";

import { type Member, type Session, holderKey, recordHolders } from "../common.js";

/** Lamports the spend scripts deposit to the shielded balance of the vault. */
const DEPOSIT = 10_000_000n;
/** Lamports the spend scripts pay to a new shielded recipient. */
const PAYMENT = 3_000_000n;
/** The indexer can be behind the RPC, and the host limits the request rate. */
const SYNC_ATTEMPTS = 120;
const SYNC_PAUSE_MILLISECONDS = 2_000;

/** A session of `connect({ spend: true })`. */
type SpendSession = Session & Readonly<{ spr: SprClient }>;
type VaultKeys = ReturnType<typeof vaultKeys>;

/**
 * Bob recovers the keys of the vault, Alice deposits to its shielded
 * balance, and Bob pays a new shielded recipient. `wrap` is the wallet call
 * that has the vault run the pool `transact`. Returns the epoch of the record.
 */
export async function spendFromVault(
  connected: Session,
  input: Readonly<{
    vault: Address;
    members: readonly Member[];
    floor: number;
    wrap: (transact: Instruction) => Promise<Instruction[]>;
  }>,
): Promise<number> {
  const { spr } = connected;
  assert.ok(spr, "a spend needs `connect({ spend: true })`");
  const session = { ...connected, spr };
  const { vault, members, floor, wrap } = input;
  const holders = recordHolders(session, members);
  const reading = { vault, holders, floor, member: holderKey(session.bob) };
  const recipient = ShieldedKeypair.generate();
  try {
    // 1. The package destroys the recovered keys when the function below
    //    returns or throws.
    const { epoch } = await withRecordKeys(session, reading, async ({ secrets }) => {
      const keys = vaultKeys(session, vault, secrets);
      let received: LocalShieldedKeys | undefined;
      try {
        received = LocalShieldedKeys.fromKeypair(recipient);
        // 2. A note of the vault opens only with a viewing key of the record.
        const before = (await shieldedWallet(session, keys)).balance(SOL_MINT).amount;
        await deposit(session, keys.address);
        const funded = await syncedBalance(session, keys, before + DEPOSIT);

        // 3. The nullifier secret builds the spend, and the wallet rule still
        //    decides if the vault signs it.
        const transact = await vaultTransactInstruction(session, {
          vault,
          keys,
          secrets,
          funded,
          recipient: recipient.shieldedAddress(),
        });
        console.log(`Bob spent ${PAYMENT} lamports: ${await session.send(await wrap(transact))}`);

        // 4. The indexer serves both balances after the spend.
        const paid = { address: recipient.shieldedAddress(), shielded: received };
        await syncedBalance(session, paid, PAYMENT);
        const kept = before + DEPOSIT - PAYMENT;
        await syncedBalance(session, keys, kept);
        console.log(`the recipient has ${PAYMENT} lamports, the vault keeps ${kept}`);
      } finally {
        received?.destroy();
        keys.shielded.destroy();
        keys.proving.destroy();
      }
    });
    return epoch;
  } finally {
    recipient.destroy();
  }
}

/**
 * The shielded address of the vault and the key holders that sync and prove
 * as the vault. The caller destroys `shielded` and `proving`.
 */
function vaultKeys({ spr }: SpendSession, vault: Address, secrets: Secrets) {
  const address = ShieldedAddress.forPda({
    pda: vault,
    nullifierPublicKey: secrets.nullifier.publicKey(),
    viewingPublicKey: secrets.viewing.publicKey(),
  });
  // The newest viewing key first, a note of an earlier epoch needs its key.
  const keys = {
    address,
    viewingKeys: [secrets.viewing, ...secrets.history.toReversed()],
    nullifierKey: secrets.nullifier,
  };
  const shielded = LocalShieldedKeys.fromKeys(keys);
  try {
    return { address, shielded, proving: LocalKeys.fromKeys(keys, spr.proofService) };
  } catch (error) {
    shielded.destroy();
    throw error;
  }
}

/** Alice deposits `DEPOSIT` to the shielded address `to`. */
async function deposit(session: SpendSession, to: ShieldedAddress): Promise<void> {
  const instruction = await depositInstruction({
    tree: session.spr.tree,
    depositor: session.alice.signer,
    deposits: [
      {
        asset: DepositAsset.sol(),
        viewTag: to.confidentialViewTag(),
        recipientOwnerHash: to.ownerHash(),
        amount: DEPOSIT,
      },
    ],
  });
  console.log(`Alice deposited ${DEPOSIT} lamports: ${await session.send([instruction])}`);
}

type Owner = Pick<VaultKeys, "address" | "shielded">;

/** The shielded wallet of `owner`, synced once with its keys. */
async function shieldedWallet(
  { spr }: SpendSession,
  { address, shielded }: Owner,
): Promise<Wallet> {
  const wallet = new Wallet({ identity: address, registry: new AssetRegistry() });
  await syncWallet({ wallet, keys: shielded, client: spr, config: { pageLimit: 50 } });
  return wallet;
}

/** Syncs the shielded wallet of `owner` until its SOL balance is `expected`. */
async function syncedBalance(
  session: SpendSession,
  owner: Owner,
  expected: bigint,
): Promise<Wallet> {
  for (let attempt = 0; attempt < SYNC_ATTEMPTS; attempt += 1) {
    const wallet = await shieldedWallet(session, owner);
    if (wallet.balance(SOL_MINT).amount === expected) return wallet;
    await sleep(SYNC_PAUSE_MILLISECONDS);
  }
  throw new Error(`the shielded balance never reached ${expected}`);
}

/**
 * The pool `transact` that pays `PAYMENT` from the notes of `funded` to
 * `recipient`, proved with the nullifier secret of the vault. The wallet runs
 * it as the vault, the payer and the owner signer, so the vault needs SOL.
 */
async function vaultTransactInstruction(
  { spr }: SpendSession,
  input: Readonly<{
    vault: Address;
    keys: VaultKeys;
    secrets: Secrets;
    funded: Wallet;
    recipient: ShieldedAddress;
  }>,
): Promise<Instruction> {
  const { vault, keys, secrets } = input;
  {
    const inputs = input.funded
      .balance(SOL_MINT)
      .utxos.map((utxo) => ProofInputUtxo.fromNullifierKey(utxo, secrets.nullifier));
    const transfer = new ConfidentialTransfer(keys.address, inputs, vault);
    transfer.send(input.recipient, SOL_MINT, PAYMENT);
    const prepared = transfer.prepare();
    const [transactionKey] = await keys.shielded.transactionKeys([
      {
        viewingPublicKey: keys.address.viewingPublicKey,
        firstNullifier: prepared.firstNullifier,
      },
    ]);
    assert.ok(transactionKey, "no transaction key for the transfer");
    let encrypted: ReturnType<typeof encryptConfidentialTransfer>;
    try {
      encrypted = encryptConfidentialTransfer(transactionKey, {
        outputs: prepared.outputs,
        assets: new AssetRegistry(),
      });
    } finally {
      transactionKey.destroy();
    }
    const proofInputs = prepared.finalize({
      txViewingPublicKey: encrypted.txViewingPublicKey,
      salt: encrypted.salt,
      payload: encrypted.payload,
    });
    return transactInstruction({
      payer: vault,
      ownerSigners: [vault],
      inputTree: spr.tree,
      outputTree: spr.tree,
      data: await spr.proveTransact(proofInputs, keys.proving),
    });
  }
}
