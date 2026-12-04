// End to end tests of the chain operations on LiteSVM with the real programs.
// They need the program and the prover binary of `just build`.
import { getUserRecordAddress } from "@heliuslabs/spr/addresses";
import { initializePoseidon } from "@heliuslabs/spr/keypair";
import { RECORD_PROGRAM_ADDRESS, getCreateRecordInstructionPlan } from "@solana-program/record";
import { SYSTEM_PROGRAM_ADDRESS } from "@solana-program/system";
import {
  type KeyPairSigner,
  address,
  appendTransactionMessageInstructions,
  assertIsTransactionWithinSizeLimit,
  createTransactionMessage,
  createTransactionPlanner,
  flattenInstructionPlan,
  flattenTransactionPlan,
  generateKeyPairSigner,
  getTransactionMessageSize,
  getTransactionMessageSizeLimit,
  lamports,
  sequentialInstructionPlan,
  setTransactionMessageFeePayerSigner,
  signTransactionMessageWithSigners,
} from "@solana/kit";
import { beforeAll, describe, expect, it } from "vitest";

import { checkApproval } from "../src/check.js";
import { type KeyRecord, Refusal, encodeKeyRecord } from "../src/record.js";
import { decryptRecord, destroySecrets, encryptRecord } from "../src/encryption.js";
import {
  closeInstructions,
  closeKeyRecordUploadInstructions,
  fetchRecord,
  fetchRegistry,
  publicationInstructions,
  recordAddress,
  uploadPlan,
} from "../src/store.js";
import { Chain, prover } from "./chain.js";
import { holderList } from "./vectors.js";

beforeAll(initializePoseidon);

/** Uploads `record` to a fresh account. Returns the upload address. */
async function upload(
  chain: Chain,
  uploader: KeyPairSigner,
  vault: KeyPairSigner,
  record: KeyRecord,
) {
  const account = await generateKeyPairSigner();
  const bytes = encodeKeyRecord(record);
  await chain.run(
    uploader,
    await uploadPlan(chain.client, {
      uploader,
      upload: account,
      vault: vault.address,
      bytes,
    }),
  );
  return account.address;
}

/** The refusal code `run` rejects with, `undefined` on a pass. */
async function refusal(run: () => Promise<unknown>) {
  return run().then(
    () => undefined,
    (error: unknown) => (error instanceof Refusal ? error.code : Promise.reject(error)),
  );
}

it("keeps upload creation and initialization in one signed packet at the split boundary", async () => {
  const chain = new Chain();
  const payer = await chain.wallet();
  const upload = await generateKeyPairSigner();
  const bytes = new Uint8Array(2000);
  const wrapped = await uploadPlan(chain.client, {
    uploader: payer,
    upload,
    vault: payer.address,
    bytes,
  });
  const ordinary = await getCreateRecordInstructionPlan(chain.client, {
    payer,
    newRecord: upload,
    authority: payer.address,
    dataLength: bytes.length,
  });
  const [allocation] = flattenInstructionPlan(ordinary);
  if (allocation?.kind !== "single") throw new Error("missing allocation");
  const template = () =>
    chain.svm.setTransactionMessageLifetimeUsingLatestBlockhash(
      setTransactionMessageFeePayerSigner(payer, createTransactionMessage({ version: 1 })),
    );
  const memo = {
    programAddress: address("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"),
    data: new Uint8Array(),
  };
  const partial = appendTransactionMessageInstructions([memo, allocation.instruction], template());
  const prefix = {
    ...memo,
    data: new Uint8Array(
      getTransactionMessageSizeLimit(partial) - getTransactionMessageSize(partial) - 1,
    ),
  };
  const planner = createTransactionPlanner({ createTransactionMessage: template });
  const ungrouped = flattenTransactionPlan(
    await planner(sequentialInstructionPlan([prefix, ordinary])),
  );
  expect(ungrouped[0]!.message.instructions.map((ix) => ix.programAddress)).toEqual([
    memo.programAddress,
    SYSTEM_PROGRAM_ADDRESS,
  ]);
  const packets = flattenTransactionPlan(
    await planner(sequentialInstructionPlan([prefix, wrapped])),
  );
  expect(packets[0]!.message.instructions.map((ix) => ix.programAddress)).toEqual([
    memo.programAddress,
  ]);
  expect(packets[1]!.message.instructions.slice(0, 4).map((ix) => ix.programAddress)).toEqual([
    SYSTEM_PROGRAM_ADDRESS,
    SYSTEM_PROGRAM_ADDRESS,
    SYSTEM_PROGRAM_ADDRESS,
    RECORD_PROGRAM_ADDRESS,
  ]);
  for (const { message } of packets)
    assertIsTransactionWithinSizeLimit(await signTransactionMessageWithSigners(message));
  const tooSmall = createTransactionPlanner({
    createTransactionMessage: template,
    maxInstructionsPerTransaction: 1,
  });
  await expect(tooSmall(wrapped)).rejects.toThrow();
});

it("builds no close of an upload the vault does not control", async () => {
  const chain = new Chain();
  const [vault, uploader] = [await chain.wallet(), await chain.wallet()];
  const { record } = encryptRecord({ vault: vault.address, holders: holderList(1) });
  const frozen = await upload(chain, uploader, vault, record);
  for (const closing of [
    { upload: frozen, vault: uploader.address },
    { upload: uploader.address, vault: vault.address },
  ]) {
    expect(await refusal(() => closeKeyRecordUploadInstructions(chain, closing))).toBe(
      "UploadNotFrozen",
    );
  }
});

it("closes an abandoned upload for the vault", async () => {
  const chain = new Chain();
  const [vault, uploader] = [await chain.wallet(), await chain.wallet()];
  // 1. An upload with no publication. Its close moves the rent to `recipient`.
  const { record } = encryptRecord({ vault: vault.address, holders: holderList(1) });
  const abandoned = await upload(chain, uploader, vault, record);
  const closing = { vault: vault.address, upload: abandoned, recipient: uploader.address };
  const expected = chain.balance(uploader.address) + chain.balance(abandoned);
  await chain.send(vault, await closeKeyRecordUploadInstructions(chain, closing), [vault]);
  expect(chain.exists(abandoned)).toBe(false);
  expect(chain.balance(uploader.address)).toBe(expected);
  // 2. The closed upload is no upload of the vault.
  expect(await refusal(() => closeKeyRecordUploadInstructions(chain, closing))).toBe(
    "UploadNotFrozen",
  );
});

it("refuses a registry address that another program owns", async () => {
  const chain = new Chain();
  const owner = await chain.wallet();
  chain.svm.setAccount({
    address: await getUserRecordAddress(owner.address),
    data: Uint8Array.of(1),
    executable: false,
    lamports: lamports(1_000_000n),
    programAddress: RECORD_PROGRAM_ADDRESS,
    space: 1n,
  });
  expect(await refusal(() => fetchRegistry(chain, [owner.address]))).toBe("InvalidRecordAccount");
});

describe("storage program", () => {
  it("publishes with a proof, rotates, and stays closed", async () => {
    const chain = new Chain();
    const [vault, payer, uploader] = [
      await chain.wallet(),
      await chain.wallet(),
      await chain.wallet(),
    ];
    // The program compares each entry key with the registry, so the holders
    // register on chain.
    const people = [await chain.person(), await chain.person(), await chain.person()];
    const [alice, bob] = [people[0]!.member, people[1]!.member];
    const holders = (count: number) =>
      people.slice(0, count).map(({ member }) => ({
        holder: member.holder,
        viewingPubkey: member.key.publicKey().toBytes(),
      }));
    // 1. Lamports sent to the record address ahead of a create read as empty.
    const [recordAccount] = await recordAddress(vault.address);
    chain.svm.setAccount({
      address: recordAccount,
      data: new Uint8Array(),
      executable: false,
      lamports: lamports(1n),
      programAddress: SYSTEM_PROGRAM_ADDRESS,
      space: 0n,
    });
    expect(await fetchRecord(chain, vault.address)).toBeUndefined();

    // 2. Create. Approve, prove and publish with a payer other than the vault.
    //    The publication closes the upload.
    const first = encryptRecord({ vault: vault.address, holders: holders(3) });
    const firstUpload = await upload(chain, uploader, vault, first.record);
    checkApproval({
      record: first.record,
      vault: vault.address,
      holders: holders(3).map((entry) => entry.holder),
      registry: registryOf(first.record),
      wallet: { kind: "none" },
      previous: undefined,
      approver: alice,
    });
    const proof = await prover(encodeKeyRecord(first.record), first.witness);
    const before = chain.balance(payer.address);
    const size = await chain.send(
      payer,
      await publicationInstructions({
        vault: vault.address,
        payer: payer.address,
        upload: firstUpload,
        record: first.record,
        wallet: { kind: "none" },
        registered: false,
        proof,
      }),
      [vault, payer],
    );
    console.log(`create with one approver: ${size} bytes`);
    expect(await fetchRecord(chain, vault.address)).toEqual({
      record: first.record,
      wallet: { kind: "none" },
    });
    expect(chain.exists(await getUserRecordAddress(vault.address))).toBe(true);
    const registry = await fetchRegistry(chain, [vault.address, uploader.address]);
    expect([...registry.keys()]).toEqual([vault.address]);
    expect(registry.get(vault.address)?.viewingPublicKey).toEqual(first.record.sharedViewingPubkey);
    expect(chain.exists(firstUpload)).toBe(false);
    expect(chain.balance(payer.address)).toBeLessThan(before);

    // 3. Rotation. The proof of the create fails for the new record, and a
    //    proof of the new record lands.
    const secrets = decryptRecord(first.record, bob);
    const second = encryptRecord({
      vault: vault.address,
      holders: holders(2),
      previous: { record: first.record, secrets },
    });
    destroySecrets(secrets);
    const rotation = {
      vault: vault.address,
      payer: payer.address,
      upload: await upload(chain, uploader, vault, second.record),
      record: second.record,
      wallet: { kind: "none" },
      registered: true,
    } as const;
    await expect(async () =>
      chain.send(payer, await publicationInstructions({ ...rotation, proof }), [vault, payer]),
    ).rejects.toThrow();
    await chain.send(
      payer,
      await publicationInstructions({
        ...rotation,
        proof: await prover(encodeKeyRecord(second.record), second.witness),
      }),
      [vault, payer],
    );
    const current = (await fetchRecord(chain, vault.address))?.record;
    expect(current?.oldKeys).toHaveLength(1);
    // 4. alice reads the first secret from the old key.
    const recovered = decryptRecord(current!, alice);
    expect(recovered.history[0]!.secretBytes()).toEqual(first.witness.viewing);

    // 5. Close is permanent, a later read refuses.
    await chain.send(
      payer,
      await closeInstructions({ vault: vault.address, recipient: payer.address, epoch: 1 }),
      [vault],
    );
    expect(await refusal(() => fetchRecord(chain, vault.address))).toBe("RecordClosed");
    const closedAccount = chain.svm.getAccount(recordAccount);
    if (!closedAccount.exists) throw new Error("closed record missing");
    const [, canonicalBump] = await recordAddress(vault.address);
    for (const data of [
      Uint8Array.of(2),
      Uint8Array.of(2, (canonicalBump + 1) & 0xff),
      Uint8Array.of(2, canonicalBump, 0),
    ]) {
      chain.svm.setAccount({ ...closedAccount, data, space: BigInt(data.length) });
      expect(await refusal(() => fetchRecord(chain, vault.address))).toBe("InvalidRecordAccount");
    }
  }, 120_000);
});

/** Each entry key registered, with no vault entry. */
function registryOf(record: KeyRecord) {
  return new Map(
    record.entries.map((entry) => [
      entry.holder,
      {
        viewingPublicKey: entry.viewingPubkey,
        nullifierPublicKey: new Uint8Array(32),
      },
    ]),
  );
}
