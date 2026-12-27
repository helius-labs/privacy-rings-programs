/**
 * Create, update and remove of a key record, with a plain keypair as the
 * vault, in LiteSVM against the Record binary dumped from mainnet. LiteSVM
 * has no user registry program, so the registry instruction is compared with
 * the one `registry.ts` builds and the Record instructions are sent.
 */
import assert from "node:assert/strict";
import { before, describe, it } from "node:test";

import type { SprClient } from "@heliuslabs/spr/client";
import {
  ShieldedKeypair,
  bytes33,
  initializePoseidon,
} from "@heliuslabs/spr/keypair";

import {
  createKeyRecordInstructions,
  updateKeyRecordInstructions,
} from "../../src/core/publish.js";
import {
  memberFromShieldedKeypair,
  memberToKeyRecipient,
  type Member,
} from "../../src/core/member.js";
import { recoverVaultSecrets } from "../../src/core/recover.js";
import { createKeyRecord, rotateKeyRecord } from "../../src/core/rotate.js";
import {
  registerKeysInstruction,
  updateKeysInstruction,
} from "../../src/registry.js";
import {
  fetchPublishedKeyRecord,
  prepareKeyRecordUpload,
} from "../../src/record/keyRecordStorage.js";
import {
  fetchPublishedRecord,
  removeRecordInstructions,
  storagePointerAddress,
} from "../../src/record/storage.js";
import { Chain } from "../chain.js";

/** Logged by the Record program for `RecordError::IncorrectAuthority`. */
const INCORRECT_AUTHORITY_LOG = /Incorrect record authority provided/;

function createMember(): Member {
  return memberFromShieldedKeypair(ShieldedKeypair.generate());
}

function createSprClient(chain: Chain): SprClient {
  return { solanaRpc: chain.rpc } as unknown as SprClient;
}

describe("key record publication", () => {
  before(async () => {
    await initializePoseidon();
  });

  it("creates record 0, updates it and removes it", async () => {
    const chain = new Chain();
    const [vault, payer] = await Promise.all([
      chain.createFundedSigner(),
      chain.createFundedSigner(),
    ]);
    const [alice, bob, carol] = [
      createMember(),
      createMember(),
      createMember(),
    ];

    // Create: record 0 for Alice and Bob.
    const firstRecord = createKeyRecord({
      accountId: vault.address,
      recipients: [memberToKeyRecipient(alice), memberToKeyRecipient(bob)],
    });
    assert.equal(firstRecord.epoch, 0n);
    const firstUpload = await prepareKeyRecordUpload({
      vault: vault.address,
      payer,
      record: firstRecord,
    });
    await chain.sendRecordUpload(payer, firstUpload);
    const [register, ...publishFirst] = await createKeyRecordInstructions({
      vault: vault.address,
      record: firstRecord,
      uploadAddress: firstUpload.address,
    });
    assert.deepEqual(
      register,
      await registerKeysInstruction(vault.address, firstRecord),
    );
    await chain.send(payer, publishFirst, [vault]);
    assert.deepEqual(
      await fetchPublishedKeyRecord(createSprClient(chain), vault.address),
      {
        address: firstUpload.address,
        record: firstRecord,
      },
    );

    // Update: Alice replaces Bob with Carol.
    const secondRecord = rotateKeyRecord({
      accountId: vault.address,
      previousRecord: firstRecord,
      rotator: alice,
      recipients: [memberToKeyRecipient(alice), memberToKeyRecipient(carol)],
    });
    assert.equal(secondRecord.epoch, 1n);
    const secondUpload = await prepareKeyRecordUpload({
      vault: vault.address,
      payer,
      record: secondRecord,
    });
    await chain.sendRecordUpload(payer, secondUpload);
    const [updateKeys, ...publishSecond] = await updateKeyRecordInstructions({
      vault: vault.address,
      record: secondRecord,
      uploadAddress: secondUpload.address,
      predecessorAddress: firstUpload.address,
    });
    assert.deepEqual(
      updateKeys,
      await updateKeysInstruction(
        vault.address,
        bytes33(secondRecord.sharedViewingPublicKey),
      ),
    );
    await chain.send(payer, publishSecond, [vault]);
    assert.deepEqual(
      await fetchPublishedKeyRecord(createSprClient(chain), vault.address),
      {
        address: secondUpload.address,
        record: secondRecord,
      },
    );
    assert.equal(chain.exists(firstUpload.address), false);
    // Carol recovers the current viewing key and the one before she joined.
    assert.equal(
      recoverVaultSecrets(secondRecord, carol).viewingKeys.length,
      2,
    );

    // Remove: both accounts close and their rent goes to the vault.
    const pointerAddress = await storagePointerAddress(vault.address);
    const rent =
      chain.balance(secondUpload.address) + chain.balance(pointerAddress);
    const vaultBalanceBefore = chain.balance(vault.address);
    await chain.send(
      payer,
      await removeRecordInstructions({
        owner: vault.address,
        currentRecordAddress: secondUpload.address,
      }),
      [vault],
    );
    assert.equal(chain.balance(vault.address), vaultBalanceBefore + rent);
    assert.equal(chain.exists(secondUpload.address), false);
    assert.equal(chain.exists(pointerAddress), false);
    assert.equal(
      await fetchPublishedRecord(chain.rpc, vault.address),
      undefined,
    );
  });

  it("publishes a first record again after a removal", async () => {
    const chain = new Chain();
    const [vault, payer] = await Promise.all([
      chain.createFundedSigner(),
      chain.createFundedSigner(),
    ]);
    const alice = createMember();
    const record = createKeyRecord({
      accountId: vault.address,
      recipients: [memberToKeyRecipient(alice)],
    });
    for (const round of [1, 2]) {
      const upload = await prepareKeyRecordUpload({
        vault: vault.address,
        payer,
        record,
      });
      await chain.sendRecordUpload(payer, upload);
      const [, ...publish] = await createKeyRecordInstructions({
        vault: vault.address,
        record,
        uploadAddress: upload.address,
      });
      await chain.send(payer, publish, [vault]);
      assert.equal(
        (await fetchPublishedRecord(chain.rpc, vault.address))?.address,
        upload.address,
        `publication ${round}`,
      );
      await chain.send(
        payer,
        await removeRecordInstructions({
          owner: vault.address,
          currentRecordAddress: upload.address,
        }),
        [vault],
      );
    }
  });

  it("does not remove a record the vault does not control", async () => {
    const chain = new Chain();
    const [vault, payer] = await Promise.all([
      chain.createFundedSigner(),
      chain.createFundedSigner(),
    ]);
    const alice = createMember();
    const record = createKeyRecord({
      accountId: vault.address,
      recipients: [memberToKeyRecipient(alice)],
    });
    const upload = await prepareKeyRecordUpload({
      vault: vault.address,
      payer,
      record,
    });
    await chain.sendRecordUpload(payer, upload);
    const [, ...publish] = await createKeyRecordInstructions({
      vault: vault.address,
      record,
      uploadAddress: upload.address,
    });
    await chain.send(payer, publish, [vault]);

    // An upload whose last transaction was not sent: the payer controls it.
    const unfrozenUpload = await prepareKeyRecordUpload({
      vault: vault.address,
      payer,
      record,
    });
    await chain.sendRecordUpload(
      payer,
      unfrozenUpload,
      unfrozenUpload.transactions.length - 1,
    );
    await assert.rejects(
      chain.send(
        payer,
        await removeRecordInstructions({
          owner: vault.address,
          currentRecordAddress: unfrozenUpload.address,
        }),
        [vault],
      ),
      INCORRECT_AUTHORITY_LOG,
    );
    // The failed removal left the published record and its pointer in place.
    assert.equal(
      (await fetchPublishedRecord(chain.rpc, vault.address))?.address,
      upload.address,
    );
  });

  it("refuses to create from a record that is not record 0", async () => {
    const chain = new Chain();
    const vault = await chain.createFundedSigner();
    const alice = createMember();
    const firstRecord = createKeyRecord({
      accountId: vault.address,
      recipients: [memberToKeyRecipient(alice)],
    });
    const secondRecord = rotateKeyRecord({
      accountId: vault.address,
      previousRecord: firstRecord,
      rotator: alice,
      recipients: [memberToKeyRecipient(alice)],
    });
    await assert.rejects(
      createKeyRecordInstructions({
        vault: vault.address,
        record: secondRecord,
        uploadAddress: vault.address,
      }),
      /the first key record is record 0, not 1/,
    );
  });
});
