/** Steps shared by the Squads network tests. */
import assert from "node:assert/strict";
import type { TestContext } from "node:test";

import {
  fetchEncodedAccount,
  type Address,
  type TransactionSigner,
} from "@solana/kit";
import type { SprClient } from "@heliuslabs/spr/client";
import { ShieldedKeypair } from "@heliuslabs/spr/keypair";
import { DepositAsset, depositInstruction } from "@heliuslabs/spr/interface";

import {
  decodeRecordAccount,
  fetchStoragePointer,
  fetchVaultRegistry,
  type KeyRecord,
  type Member,
  memberFromShieldedKeypair,
  memberToKeyRecipient,
  type RecordUpload,
  type VaultRegistry,
} from "@heliuslabs/shared-key-storage";
import { fetchSettings } from "../../helpers/smart-account/account.js";
import {
  ALL_PERMISSIONS,
  executeTransactionSyncV2Instruction,
} from "../../helpers/smart-account/program.js";
import { vaultKeys } from "../../helpers/spend.js";
import { createSmartAccount } from "../flows.js";
import { send, transferSol } from "./send.js";

/**
 * Partial uploads never change the published pointer; uploads the payer still
 * controls are cancelled and refunded afterwards.
 */
export async function uploadRecord(
  client: SprClient,
  payer: TransactionSigner,
  owner: Address,
  upload: RecordUpload,
  t: TestContext,
): Promise<void> {
  t.after(async () => {
    const account = await fetchEncodedAccount(
      client.solanaRpc,
      upload.address,
      { commitment: "confirmed" },
    );
    if (
      account.exists &&
      decodeRecordAccount(account.data).authority === payer.address
    ) {
      await send(client, payer, [upload.closeInstruction]);
    }
  });
  const previous = await fetchStoragePointer(client.solanaRpc, owner);
  for (const instructions of upload.transactions) {
    await send(client, payer, instructions);
    assert.deepEqual(
      await fetchStoragePointer(client.solanaRpc, owner),
      previous,
      "upload leaves the published pointer unchanged",
    );
  }
}

/** `count` fresh members; their leftover SOL returns to the payer afterwards. */
export async function freshMembers(
  client: SprClient,
  payer: TransactionSigner,
  count: number,
  t: TestContext,
): Promise<Member[]> {
  const members = Array.from({ length: count }, () =>
    memberFromShieldedKeypair(ShieldedKeypair.generate()),
  );
  t.after(async () => {
    for (const member of members) {
      const balance = await client.getBalance(member.signer.address);
      if (balance > 0n) {
        await send(client, payer, [
          transferSol(member.signer, payer.address, balance),
        ]);
      }
    }
  });
  return members;
}

/** The registered viewing key and the current key record of `vault`. */
export async function vaultRegistry(
  client: SprClient,
  vault: Address,
): Promise<VaultRegistry> {
  const registry = await fetchVaultRegistry(client, vault);
  assert(registry !== undefined, "the vault is registered");
  return registry;
}

/** The registry state after `upload` of `record` became the vault's current record. */
export function publishedRegistry(
  record: KeyRecord,
  upload: RecordUpload,
): VaultRegistry {
  return {
    registeredViewingPublicKey: record.sharedViewingPublicKey,
    publishedKeyRecord: { address: upload.address, record },
  };
}

export async function depositToVault(
  client: SprClient,
  depositor: TransactionSigner,
  vaultAddress: ReturnType<typeof vaultKeys>["address"],
  amount: bigint,
): Promise<void> {
  await send(client, depositor, [
    await depositInstruction({
      tree: client.tree,
      depositor,
      deposits: [
        {
          asset: DepositAsset.sol(),
          viewTag: vaultAddress.confidentialViewTag(),
          recipientOwnerHash: vaultAddress.ownerHash(),
          amount,
        },
      ],
    }),
  ]);
}

/** Keypair 1 creates a 2-of-2 account for Keypair 1 and Keypair 2 and funds its vault. */
export async function createTwoOfTwo(
  client: SprClient,
  payer: TransactionSigner,
  members: readonly Member[],
  t: TestContext,
) {
  const [keypair1, keypair2] = members;
  assert(keypair1 && keypair2);
  // The creator pays Squads' account rent; the sponsor pays transaction fees.
  await send(client, payer, [
    transferSol(payer, keypair1.signer.address, 30_000_000n),
  ]);
  const created = await createSmartAccount({
    client,
    creator: keypair1.signer,
    threshold: 2,
    signers: [keypair1, keypair2].map((member) => ({
      ...memberToKeyRecipient(member),
      permissions: ALL_PERMISSIONS,
    })),
  });
  // The vault pays the registry rent and the SPP fees inside the Squads CPIs.
  t.after(async () => {
    const balance = await client.getBalance(created.vault);
    if (balance === 0n) return;
    const settings = await fetchSettings(client, created.settings);
    const approvers = members
      .filter((member) =>
        settings.signers.some(({ key }) => key === member.signer.address),
      )
      .map((member) => member.signer);
    await send(client, payer, [
      await executeTransactionSyncV2Instruction({
        settings: created.settings,
        approvers,
        inner: [transferSol(created.vault, payer.address, balance)],
      }),
    ]);
  });
  await send(client, payer, [
    created.instruction,
    transferSol(payer, created.vault, 20_000_000n),
  ]);
  return created;
}
