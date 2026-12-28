/**
 * Close on devnet or mainnet using the deployed programs: Keypair 1 and Keypair 2 close
 * the vault's key record and its storage pointer in one Squads transaction,
 * the rent goes to the vault, and nobody can recover the keys from the vault
 * any more.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { initializePoseidon } from "@heliuslabs/spr/keypair";
import {
  destroyVaultSecrets,
  fetchPublishedKeyRecord,
  prepareKeyRecordUpload,
  removeRecordInstructions,
  storagePointerAddress,
} from "@heliuslabs/shared-key-storage";
import { executeTransactionSyncV2Instruction } from "../../helpers/smart-account/program.js";
import { recoverSmartAccountVaultKeys } from "../../helpers/smart-account/recover.js";
import { registerSmartAccountVaultInstruction } from "../../helpers/smart-account/register.js";
import { createTwoOfTwo, freshMembers, uploadRecord } from "./steps.js";
import { networkSetup, send } from "./send.js";

test(
  "close removes the key record and nobody recovers the keys afterwards",
  { timeout: 300_000 },
  async (t) => {
    await initializePoseidon();
    const { client, payer } = await networkSetup();
    const members = await freshMembers(client, payer, 2, t);
    const [keypair1, keypair2] = members;
    assert(keypair1 && keypair2);
    const created = await createTwoOfTwo(client, payer, members, t);
    const { settings, vault } = created;

    // Register: Keypair 1 uploads record 0, and the vault publishes it.
    const upload = await prepareKeyRecordUpload({
      vault,
      payer,
      record: created.record,
    });
    await uploadRecord(client, payer, vault, upload, t);
    await send(client, payer, [
      await registerSmartAccountVaultInstruction({
        client,
        settings,
        approvers: [keypair1.signer, keypair2.signer],
        record: created.record,
        upload: upload.address,
      }),
    ]);
    for (const member of members) {
      destroyVaultSecrets(
        await recoverSmartAccountVaultKeys({ client, settings, member }),
      );
    }

    // Close: one Squads transaction, co-signed by Keypair 1 and Keypair 2.
    const pointer = await storagePointerAddress(vault);
    const recordRent = await client.getBalance(upload.address);
    const pointerRent = await client.getBalance(pointer);
    const vaultBefore = await client.getBalance(vault);
    assert(recordRent > 0n && pointerRent > 0n);
    await send(client, payer, [
      await executeTransactionSyncV2Instruction({
        settings,
        approvers: [keypair1.signer, keypair2.signer],
        inner: await removeRecordInstructions({
          owner: vault,
          currentRecordAddress: upload.address,
        }),
      }),
    ]);

    // The record and the pointer are gone and their rent is the vault's.
    assert.equal(await fetchPublishedKeyRecord(client, vault), undefined);
    assert.equal(await client.getAccount(upload.address), undefined);
    assert.equal(await client.getAccount(pointer), undefined);
    assert.equal(
      await client.getBalance(vault),
      vaultBefore + recordRent + pointerRent,
    );
    for (const member of members) {
      await assert.rejects(
        recoverSmartAccountVaultKeys({ client, settings, member }),
        /has no key record/,
      );
    }
  },
);
