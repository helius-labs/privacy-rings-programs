/**
 * Create, Register, Spend and Rotate on devnet or mainnet using the deployed
 * programs. The main test is one test
 * because each step builds on the last.
 */
import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";

import type { TransactionSigner } from "@solana/kit";
import { SOL_MINT } from "@heliuslabs/spr";
import type { SprClient } from "@heliuslabs/spr/client";
import { ShieldedKeypair, initializePoseidon } from "@heliuslabs/spr/keypair";
import { LocalShieldedKeys } from "@heliuslabs/spr/transaction";

import {
  deriveMemberKemKeypair,
  type Member,
  memberToKeyRecipient,
  prepareKeyRecordUpload,
  recoverSharedSecrets,
} from "@heliuslabs/shared-key-storage";
import { fetchSettings } from "../../helpers/smart-account/account.js";
import {
  executeTransactionSyncV2Instruction,
  ALL_PERMISSIONS,
  SmartAccountPermission,
} from "../../helpers/smart-account/program.js";
import { recoverSmartAccountVaultKeys } from "../../helpers/smart-account/recover.js";
import { registerSmartAccountVaultInstruction } from "../../helpers/smart-account/register.js";
import {
  checkRegistration,
  checkRotation,
  createSmartAccount,
  rotateSmartAccount,
} from "../flows.js";
import { smartAccountSpendInstruction } from "../../helpers/smart-account/spend.js";
import { vaultKeys } from "../../helpers/spend.js";
import {
  depositToVault,
  publishedRegistry,
  createTwoOfTwo,
  freshMembers,
  uploadRecord,
  vaultRegistry,
} from "./steps.js";
import { networkSetup, send, syncedSolBalance, transferSol } from "./send.js";

test(
  "create, register, spend and rotate a private smart account",
  { timeout: 600_000 },
  async (t) => {
    await initializePoseidon();
    const { client, payer } = await networkSetup();
    // 1. Derive: each signer derives its own shielded keypair.
    const members = await freshMembers(client, payer, 3, t);
    const [keypair1, keypair2, keypair3] = members;
    assert(keypair1 && keypair2 && keypair3);
    const recipient = ShieldedKeypair.generateV1();

    // 1. Create: Keypair 1 creates a 2-of-2 account for Keypair 1 and Keypair 2.
    const created = await createTwoOfTwo(client, payer, members, t);
    const settings = await fetchSettings(client, created.settings);
    assert.equal(settings.threshold, 2);
    assert.deepEqual(
      settings.signers.map((signer) => signer.key).sort(),
      [keypair1.signer.address, keypair2.signer.address].sort(),
    );

    // Upload, check, then Register: each approver checks the frozen upload,
    // decrypts its entry of record 0 and checks the Register instruction it is
    // asked to sign; the vault registers the keys and points its storage
    // pointer at the record.
    const firstUpload = await prepareKeyRecordUpload({
      vault: created.vault,
      payer,
      record: created.record,
    });
    await uploadRecord(client, payer, created.vault, firstUpload, t);
    const register = await registerSmartAccountVaultInstruction({
      client,
      settings: created.settings,
      approvers: [keypair1.signer, keypair2.signer],
      record: created.record,
      upload: firstUpload.address,
    });
    for (const approver of [keypair1, keypair2]) {
      await checkRegistration({
        client,
        settings: created.settings,
        record: created.record,
        upload: firstUpload.address,
        member: approver,
        approvers: [keypair1.signer.address, keypair2.signer.address],
        proposed: [register],
      });
    }
    await send(client, payer, [register]);
    assert.deepEqual(
      await vaultRegistry(client, created.vault),
      publishedRegistry(created.record, firstUpload),
    );
    const keypair2Keys = await recoverSmartAccountVaultKeys({
      client,
      settings: created.settings,
      member: keypair2,
    });
    assert.deepEqual(keypair2Keys.record, created.record);

    // Fund the vault's private balance.
    const vault = vaultKeys(
      client,
      created.vault,
      keypair2Keys.sharedSecrets,
      keypair2Keys.viewingKeys,
    );
    await depositToVault(client, payer, vault.address, 10_000_000n);
    const funded = await syncedSolBalance(
      client,
      vault.address,
      vault.shielded,
      10_000_000n,
    );

    // 3. Spend: Keypair 2 initiates a 3,000,000-lamport payment, Keypair 1 approves.
    await send(client, payer, [
      await smartAccountSpendInstruction({
        client,
        settings: created.settings,
        approvers: [keypair1.signer, keypair2.signer],
        secrets: keypair2Keys.sharedSecrets,
        viewingKeys: keypair2Keys.viewingKeys,
        inputs: funded.balance(SOL_MINT).utxos,
        payments: [
          {
            recipient: recipient.shieldedAddress(),
            asset: SOL_MINT,
            amount: 3_000_000n,
          },
        ],
      }),
    ]);
    await syncedSolBalance(client, vault.address, vault.shielded, 7_000_000n);
    await syncedSolBalance(
      client,
      recipient.shieldedAddress(),
      LocalShieldedKeys.fromKeypair(recipient),
      3_000_000n,
    );

    // 2. Rotate: Keypair 1 replaces Keypair 2 with Keypair 3, threshold stays 2.
    const rotation = await rotateSmartAccount({
      client,
      settings: created.settings,
      rotator: keypair1,
      payer,
      approvers: [keypair1.signer, keypair2.signer],
      keep: [keypair1.signer.address],
      add: [
        {
          signer: keypair3.signer.address,
          permissions: ALL_PERMISSIONS,
          kemPublicKey: memberToKeyRecipient(keypair3).kemPublicKey,
        },
      ],
      threshold: 2,
    });
    assert.equal(rotation.record.epoch, 1n);
    // Approve: both approvers check the upload and the instructions they
    // are asked to sign. Keypair 1 stays a signer, so it also decrypts its entry;
    // Keypair 2 is removed and has none.
    await uploadRecord(client, payer, created.vault, rotation.upload, t);
    for (const approver of [keypair1, keypair2]) {
      await checkRotation({
        client,
        settings: created.settings,
        record: rotation.record,
        upload: rotation.upload.address,
        member: approver,
        approvers: [keypair1.signer.address, keypair2.signer.address],
        rentPayer: keypair1.signer.address,
        keep: [keypair1.signer.address],
        add: [{ key: keypair3.signer.address, permissions: ALL_PERMISSIONS }],
        threshold: 2,
        proposed: rotation.instructions,
      });
    }
    // The rotation closes record 0 and its rent goes to the vault.
    const firstRent = await client.getBalance(firstUpload.address);
    const vaultBefore = await client.getBalance(created.vault);
    assert(firstRent > 0n);
    await send(client, payer, rotation.instructions);
    assert.equal(
      await client.getBalance(created.vault),
      vaultBefore + firstRent,
    );
    const rotated = await fetchSettings(client, created.settings);
    assert.deepEqual(
      rotated.signers.map((signer) => signer.key).sort(),
      [keypair1.signer.address, keypair3.signer.address].sort(),
    );
    assert.deepEqual(
      await vaultRegistry(client, created.vault),
      publishedRegistry(rotation.record, rotation.upload),
    );
    assert.deepEqual(
      rotation.record.nullifierPublicKey,
      created.record.nullifierPublicKey,
    );
    assert.throws(
      () =>
        recoverSharedSecrets(
          rotation.record,
          keypair2.signer.address,
          deriveMemberKemKeypair(keypair2),
        ),
      /no entry/,
    );

    // Keypair 3 can decrypt the remaining UTXO even though it predates its membership.
    const keypair3Keys = await recoverSmartAccountVaultKeys({
      client,
      settings: created.settings,
      member: keypair3,
    });
    assert.equal(keypair3Keys.viewingKeys.length, 2);
    const keypair3Vault = vaultKeys(
      client,
      created.vault,
      keypair3Keys.sharedSecrets,
      keypair3Keys.viewingKeys,
    );
    await syncedSolBalance(
      client,
      keypair3Vault.address,
      keypair3Vault.shielded,
      7_000_000n,
    );

    // Keypair 1 was a signer before the rotate, so it still decrypts the vault's
    // older UTXO with the earlier viewing key retained in the current record,
    // and spends it with Keypair 3.
    const keypair1Keys = await recoverSmartAccountVaultKeys({
      client,
      settings: created.settings,
      member: keypair1,
    });
    assert.equal(keypair1Keys.viewingKeys.length, 2);
    const keypair1Vault = vaultKeys(
      client,
      created.vault,
      keypair1Keys.sharedSecrets,
      keypair1Keys.viewingKeys,
    );
    const beforeSpend = await syncedSolBalance(
      client,
      keypair1Vault.address,
      keypair1Vault.shielded,
      7_000_000n,
    );
    await send(client, payer, [
      await smartAccountSpendInstruction({
        client,
        settings: created.settings,
        approvers: [keypair1.signer, keypair3.signer],
        secrets: keypair1Keys.sharedSecrets,
        viewingKeys: keypair1Keys.viewingKeys,
        inputs: beforeSpend.balance(SOL_MINT).utxos,
        payments: [
          {
            recipient: recipient.shieldedAddress(),
            asset: SOL_MINT,
            amount: 2_000_000n,
          },
        ],
      }),
    ]);

    // The same keys also decrypt the change sent under the new viewing key.
    await syncedSolBalance(
      client,
      keypair3Vault.address,
      keypair3Vault.shielded,
      5_000_000n,
    );
    await syncedSolBalance(
      client,
      recipient.shieldedAddress(),
      LocalShieldedKeys.fromKeypair(recipient),
      5_000_000n,
    );

    // A key-only rotate: same signers and threshold, so the transaction
    // carries only the registry key update and the new record.
    const keyOnly = await rotateSmartAccount({
      client,
      settings: created.settings,
      rotator: keypair3,
      payer,
      approvers: [keypair1.signer, keypair3.signer],
      keep: [keypair1.signer.address, keypair3.signer.address],
      add: [],
      threshold: 2,
    });
    assert.equal(keyOnly.instructions.length, 1);
    await uploadRecord(client, payer, created.vault, keyOnly.upload, t);
    await checkRotation({
      client,
      settings: created.settings,
      record: keyOnly.record,
      upload: keyOnly.upload.address,
      member: keypair1,
      approvers: [keypair1.signer.address, keypair3.signer.address],
      rentPayer: keypair3.signer.address,
      keep: [keypair1.signer.address, keypair3.signer.address],
      add: [],
      threshold: 2,
      proposed: keyOnly.instructions,
    });
    await send(client, payer, keyOnly.instructions);
    assert.deepEqual(
      await vaultRegistry(client, created.vault),
      publishedRegistry(keyOnly.record, keyOnly.upload),
    );
    assert.equal(await client.getAccount(firstUpload.address), undefined);
    assert.equal(await client.getAccount(rotation.upload.address), undefined);
    const keypair3After = await recoverSmartAccountVaultKeys({
      client,
      settings: created.settings,
      member: keypair3,
    });
    assert.equal(keypair3After.record.epoch, 2n);
    assert.equal(keypair3After.viewingKeys.length, 3);
    const keypair3AfterVault = vaultKeys(
      client,
      created.vault,
      keypair3After.sharedSecrets,
      keypair3After.viewingKeys,
    );
    await syncedSolBalance(
      client,
      keypair3AfterVault.address,
      keypair3AfterVault.shielded,
      5_000_000n,
    );
  },
);

test(
  "rotate needs a registered vault, and a second register fails on chain",
  { timeout: 300_000 },
  async (t) => {
    await initializePoseidon();
    const { client, payer } = await networkSetup();
    const members = await freshMembers(client, payer, 2, t);
    const [keypair1, keypair2] = members;
    assert(keypair1 && keypair2);
    const created = await createTwoOfTwo(client, payer, members, t);
    const rotateKeys = {
      client,
      settings: created.settings,
      rotator: keypair1,
      payer,
      approvers: [keypair1.signer, keypair2.signer],
      keep: [keypair1.signer.address, keypair2.signer.address],
      add: [],
      threshold: 2,
    };

    // No key record is on chain before Register.
    await assert.rejects(rotateSmartAccount(rotateKeys), /not registered/);

    const firstUpload = await prepareKeyRecordUpload({
      vault: created.vault,
      payer,
      record: created.record,
    });
    await uploadRecord(client, payer, created.vault, firstUpload, t);
    const register = await registerSmartAccountVaultInstruction({
      client,
      settings: created.settings,
      approvers: [keypair1.signer, keypair2.signer],
      record: created.record,
      upload: firstUpload.address,
    });
    await send(client, payer, [register]);

    // Adding a current signer is refused; it belongs in `keep`.
    await assert.rejects(
      rotateSmartAccount({
        ...rotateKeys,
        keep: [keypair1.signer.address],
        add: [
          {
            signer: keypair2.signer.address,
            permissions: SmartAccountPermission.Vote,
            kemPublicKey: memberToKeyRecipient(keypair2).kemPublicKey,
          },
        ],
      }),
      /already a signer/,
    );

    // A rotate, then a replay of the register: the registry refuses to
    // create the vault's record twice, so the replay cannot put record 0's
    // keys back.
    const rotation = await rotateSmartAccount(rotateKeys);
    await uploadRecord(client, payer, created.vault, rotation.upload, t);
    await send(client, payer, rotation.instructions);
    await assert.rejects(send(client, payer, [register]), (error: Error) =>
      /requires an uninitialized account/.test(String(error.cause)),
    );
    assert.deepEqual(
      await vaultRegistry(client, created.vault),
      publishedRegistry(rotation.record, rotation.upload),
    );
  },
);
