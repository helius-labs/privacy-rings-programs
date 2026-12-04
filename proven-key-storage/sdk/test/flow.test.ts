// Tests of the role calls on LiteSVM. Each case shows a call refuses ahead of
// its result, the property the package entry gives a caller. A case that
// publishes needs the prover binary of `just build`.
import { createHash } from "node:crypto";

import { getUserRecordAddress } from "@heliuslabs/spr/addresses";
import { getRegisterInstructionAsync } from "@heliuslabs/spr/instructions";
import {
  NullifierKey,
  ShieldedKeypair,
  ViewingKey,
  initializePoseidon,
} from "@heliuslabs/spr/keypair";
import { RECORD_META_DATA_SIZE, getRecordAddressWithSeed } from "@solana-program/record";
import {
  AccountRole,
  type Address,
  type Instruction,
  address,
  bytesEqual,
  generateKeyPairSigner,
  lamports,
} from "@solana/kit";
import { beforeAll, describe, expect, it, vi } from "vitest";

import * as entry from "../src/index.js";
import {
  type Proposal,
  type Prover,
  Refusal,
  type Wallet,
  STORAGE_PROGRAM_ADDRESS,
  type EncryptContext,
  type Witness,
  checkProposedInstructions,
  closeKeyRecordInstructions,
  closeKeyRecordReviewInstructions,
  closeKeyRecordUploadInstructions,
  createKeyRecord,
  decodeKeyRecord,
  destroySecrets,
  fetchCurrentKeyRecord,
  fetchProposedKeyRecord,
  publishKeyRecordInstructions,
  recoverRecordKeys,
  recordAddress,
  rotatedKeyRecord,
  withRecordKeys,
} from "../src/index.js";
import { openReview, sealReview } from "../src/encryption.js";
import { MAX_HOLDERS } from "../src/record.js";
import { Chain, type Person, prover as localProver } from "./chain.js";

beforeAll(initializePoseidon);

const addresses = (people: readonly Person[]) => people.map(({ member }) => member.holder);
/** The test vault is a keypair, a wallet with no member check. */
const wallet: Wallet = { kind: "none" };

/** The refusal code `run` rejects with, `undefined` on a pass. */
async function refusal(run: () => Promise<unknown>) {
  return run().then(
    () => undefined,
    (error: unknown) => (error instanceof Refusal ? error.code : Promise.reject(error)),
  );
}

/** Milliseconds for a test that runs the prover binary. */
const PROVING_TIMEOUT = 180_000;
/** The storage program refuses an epoch other than the one it holds. */
const EPOCH_MISMATCH = "Custom(4)";
/** The storage program refuses an upload other than the signed hash names. */
const RECORD_HASH_MISMATCH = "Custom(2)";
/** A proof of the right length that no program verifies. */
const unverified: Prover = async () => new Uint8Array(192);

/** The review account of `upload`. */
const reviewOf = (upload: Address) =>
  getRecordAddressWithSeed({ baseAddress: upload, seed: "key-record-review" });

/** A vault, two registered holders and the helpers of one test. */
async function world(prover: Prover = localProver) {
  const chain = new Chain();
  const [vault, uploader] = [await chain.wallet(), await chain.wallet()];
  const [alice, bob] = [await chain.person(), await chain.person()];
  const context: EncryptContext = { rpc: chain.rpc, client: chain.client, prover };
  const encrypting = async (holders: readonly Person[]) => ({
    vault: vault.address,
    holders: addresses(holders),
    uploader,
    upload: await generateKeyPairSigner(),
  });
  // The approver checks the record bytes, the upload follows the approval,
  // then the vault signs the publication.
  const publish = async (proposal: Proposal, holders: readonly Person[]) => {
    const publication = { vault: vault.address, wallet, holders: addresses(holders), ...proposal };
    const instructions = await publishKeyRecordInstructions(context, publication);
    await chain.run(uploader, proposal.plan);
    await chain.send(vault, instructions, [vault]);
  };
  const create = async (holders: readonly Person[]) =>
    publish(await createKeyRecord(context, await encrypting(holders)), holders);
  return { chain, vault, uploader, alice, bob, context, encrypting, publish, create };
}

describe("package entry", () => {
  it("exports the role calls, the record codec and address, and no record check", () => {
    expect(Object.keys(entry).sort()).toEqual([
      "Refusal",
      "STORAGE_PROGRAM_ADDRESS",
      "checkProposedInstructions",
      "closeKeyRecordInstructions",
      "closeKeyRecordReviewInstructions",
      "closeKeyRecordUploadInstructions",
      "createKeyRecord",
      "decodeKeyRecord",
      "destroySecrets",
      "encodeKeyRecord",
      "fetchCurrentKeyRecord",
      "fetchProposedKeyRecord",
      "publishKeyRecordInstructions",
      "recordAddress",
      "recoverRecordKeys",
      "rotatedKeyRecord",
      "withRecordKeys",
    ]);
  });
});

describe("proposed instructions", () => {
  const [program, other, first, second] = [
    STORAGE_PROGRAM_ADDRESS,
    address("11111111111111111111111111111111"),
    address("SysvarRent111111111111111111111111111111111"),
    address("SysvarC1ock11111111111111111111111111111111"),
  ];
  const accounts = [first, second].map((account) => ({
    address: account,
    role: AccountRole.READONLY,
  }));
  const rebuilt: Instruction[] = [
    { programAddress: program, accounts, data: Uint8Array.of(1, 2) },
    { programAddress: other, data: Uint8Array.of(3) },
  ];
  const mismatch = (proposed: readonly Instruction[]) =>
    refusal(async () => checkProposedInstructions({ rebuilt, proposed }));

  it("passes the same list, also with other account roles", async () => {
    expect(await mismatch(rebuilt.map((instruction) => ({ ...instruction })))).toBeUndefined();
    const merged = accounts.map((account) => ({ ...account, role: AccountRole.WRITABLE_SIGNER }));
    expect(await mismatch([{ ...rebuilt[0]!, accounts: merged }, rebuilt[1]!])).toBeUndefined();
    // Absent accounts and data are an empty list and no bytes.
    const bare = { programAddress: other };
    const empty = { ...bare, accounts: [], data: new Uint8Array() };
    checkProposedInstructions({ rebuilt: [bare], proposed: [empty] });
  });

  it("refuses each other list", async () => {
    const [publish, last] = [rebuilt[0]!, rebuilt[1]!];
    for (const proposed of [
      [{ ...publish, data: Uint8Array.of(1, 3) }, last],
      [{ ...publish, data: Uint8Array.of(1, 2, 0) }, last],
      [{ ...publish, accounts: [...accounts].reverse() }, last],
      [{ ...publish, accounts: accounts.slice(1) }, last],
      [{ ...publish, accounts: [...accounts, accounts[0]!] }, last],
      [{ ...publish, programAddress: other }, last],
      [...rebuilt, last],
      [publish],
      [last, publish],
      [],
    ]) {
      expect(await mismatch(proposed)).toBe("ProposalMismatch");
    }
  });

  it("refuses a proposed account with no signer or no writable role of the rebuilt one", async () => {
    const signing = accounts.map((account) => ({ ...account, role: AccountRole.WRITABLE_SIGNER }));
    const needed = [{ ...rebuilt[0]!, accounts: signing }];
    for (const role of [AccountRole.WRITABLE, AccountRole.READONLY_SIGNER]) {
      const demoted = [{ ...needed[0]!, accounts: [signing[0]!, { ...signing[1]!, role }] }];
      expect(
        await refusal(async () =>
          checkProposedInstructions({ rebuilt: needed, proposed: demoted }),
        ),
      ).toBe("ProposalMismatch");
    }
  });
});

describe("role calls", () => {
  it(
    "reads only a record that passes the read checks",
    async () => {
      const { chain, vault, alice, bob, context, encrypting, publish, create } = await world();
      const reading = { vault: vault.address, floor: 0 };
      // 1. No record. A read is `undefined`, a role that needs a record refuses.
      expect(await fetchCurrentKeyRecord(context, reading)).toBeUndefined();
      const recovery = { ...reading, member: alice.member };
      expect(await refusal(() => recoverRecordKeys(context, recovery))).toBe(
        "InvalidRecordAccount",
      );
      expect(await refusal(() => closeKeyRecordInstructions(context, reading))).toBe(
        "InvalidRecordAccount",
      );
      // A floor above 0 names an epoch the vault never had.
      expect(await refusal(() => fetchCurrentKeyRecord(context, { ...reading, floor: 1 }))).toBe(
        "StaleEpoch",
      );

      // 2. Create, then rotate. The read returns the record of epoch 1.
      await create([alice, bob]);
      const approved = await closeKeyRecordInstructions(context, reading);
      const rotation = { ...(await encrypting([alice])), rotator: bob.member, floor: 0 };
      await publish(await rotatedKeyRecord(context, rotation), [alice]);
      // The program refuses a close the vault approved ahead of the rotation.
      await expect(chain.send(vault, approved, [vault])).rejects.toThrow(EPOCH_MISMATCH);
      const confirmedStart = chain.commitments.length;
      const stored = await fetchCurrentKeyRecord(context, reading);
      expect(stored?.wallet).toEqual(wallet);
      const record = stored?.record;
      expect(record?.oldKeys).toHaveLength(1);
      expect(record?.entries.map((entry) => entry.holder)).toEqual([alice.member.holder]);

      // 3. A floor above the epoch refuses the read, the recover and the close.
      const stale = { vault: vault.address, floor: 2 };
      expect(await refusal(() => fetchCurrentKeyRecord(context, stale))).toBe("StaleEpoch");
      expect(
        await refusal(() => recoverRecordKeys(context, { ...stale, member: alice.member })),
      ).toBe("StaleEpoch");
      expect(await refusal(() => closeKeyRecordInstructions(context, stale))).toBe("StaleEpoch");

      // 4. A reader that gives the wallet members refuses another holder set.
      //    The rotation above ran with members other than the record holders.
      const members = (people: readonly Person[]) => ({ ...reading, holders: addresses(people) });
      expect((await fetchCurrentKeyRecord(context, members([alice])))?.record.oldKeys).toHaveLength(
        1,
      );
      expect(await refusal(() => fetchCurrentKeyRecord(context, members([alice, bob])))).toBe(
        "HolderSetMismatch",
      );
      const drifted = { ...members([bob]), member: alice.member };
      expect(await refusal(() => recoverRecordKeys(context, drifted))).toBe("HolderSetMismatch");

      // 5. Each read since the rotation used `confirmed`. A context names
      //    another level. The RPC client leaves `finalized` out, it is the
      //    default of a node.
      expect(new Set(chain.commitments.slice(confirmedStart))).toEqual(new Set(["confirmed"]));
      await fetchCurrentKeyRecord({ ...context, commitment: "finalized" }, reading);
      expect(chain.commitments.slice(-2)).toEqual([undefined, undefined]);

      // 6. Clear one set bit of the registered nullifier key. The record no
      //    longer matches the registry, and no read returns it.
      const registered = chain.svm.getAccount(await getUserRecordAddress(vault.address));
      if (!registered.exists) throw new Error("registry entry is missing");
      const at = Buffer.from(registered.data).indexOf(Uint8Array.from(record!.nullifierPubkey));
      expect(at).toBeGreaterThanOrEqual(0);
      const set = registered.data.findIndex((byte, index) => index >= at && byte !== 0);
      chain.svm.setAccount({
        ...registered,
        data: registered.data.map((byte, index) => (index === set ? byte & (byte - 1) : byte)),
      });
      expect(await refusal(() => fetchCurrentKeyRecord(context, reading))).toBe("RegistryMismatch");
      expect(await refusal(() => recoverRecordKeys(context, recovery))).toBe("RegistryMismatch");
      // 7. The close reads no registry, the vault still closes its record. A
      //    closed record refuses a read and a create.
      await chain.send(vault, await closeKeyRecordInstructions(context, reading), [vault]);
      expect(await refusal(() => fetchCurrentKeyRecord(context, reading))).toBe("RecordClosed");
      const again = await encrypting([alice]);
      expect(await refusal(() => createKeyRecord(context, again))).toBe("RecordClosed");
    },
    PROVING_TIMEOUT,
  );

  it(
    "registers a prefunded vault and rejects a foreign empty record",
    async () => {
      const { chain, context, vault, alice, create } = await world();
      chain.svm.airdrop(await getUserRecordAddress(vault.address), lamports(1_000_000n));
      await create([alice]);
      const reading = { vault: vault.address, floor: 0 };
      const recovered = await recoverRecordKeys(context, { ...reading, member: alice.member });
      destroySecrets(recovered.secrets);
      const [record] = await recordAddress(vault.address);
      chain.svm.setAccount({
        address: record,
        programAddress: alice.signer.address,
        lamports: lamports(1_000_000n),
        executable: false,
        data: new Uint8Array(),
        space: 0n,
      });
      expect(await refusal(() => fetchCurrentKeyRecord(context, reading))).toBe(
        "InvalidRecordAccount",
      );
    },
    PROVING_TIMEOUT,
  );

  it("builds no publication past a failed approval check", async () => {
    const { chain, vault, uploader, alice, bob, context, encrypting } = await world(unverified);
    // 1. An unregistered holder refuses at the create.
    const stranger = (await generateKeyPairSigner()).address;
    const unregistered = { ...(await encrypting([alice])), holders: [stranger] };
    expect(await refusal(() => createKeyRecord(context, unregistered))).toBe("ViewingKeyMismatch");

    // 2. The create reads at the context commitment and sends nothing.
    const start = chain.commitments.length;
    const proposal = await createKeyRecord(context, await encrypting([alice, bob]));
    expect(new Set(chain.commitments.slice(start))).toEqual(new Set(["confirmed"]));
    expect(chain.exists(proposal.upload)).toBe(false);
    const publication = {
      vault: vault.address,
      wallet,
      holders: addresses([alice, bob]),
      ...proposal,
    };
    // 3. Another vault is not the vault of the record.
    const foreign = { ...publication, vault: uploader.address };
    expect(await refusal(() => publishKeyRecordInstructions(context, foreign))).toBe(
      "VaultMismatch",
    );
    // 4. A holder set other than the set of the record refuses.
    const fewer = { ...publication, holders: addresses([alice]) };
    expect(await refusal(() => publishKeyRecordInstructions(context, fewer))).toBe(
      "HolderSetMismatch",
    );
    // 5. Cut or extended bytes are no record, and a changed entry does not
    //    open for its holder.
    for (const record of [proposal.record.subarray(1), Uint8Array.of(...proposal.record, 0)]) {
      expect(
        await refusal(() => publishKeyRecordInstructions(context, { ...publication, record })),
      ).toBe("MalformedKeyRecord");
    }
    const changed = Uint8Array.from(proposal.record);
    changed[changed.length - 1]! ^= 1;
    const { holder } = decodeKeyRecord(changed).entries.at(-1)!;
    const approver = [alice, bob].find(({ member }) => member.holder === holder)!.member;
    const opening = { ...publication, record: changed, approver };
    expect(await refusal(() => publishKeyRecordInstructions(context, opening))).toBe(
      "SecretMismatch",
    );
    // 6. The record of the proposal builds with no upload on chain, each read
    //    `confirmed`.
    const reads = chain.commitments.length;
    expect(await publishKeyRecordInstructions(context, publication)).not.toHaveLength(0);
    expect(new Set(chain.commitments.slice(reads))).toEqual(new Set(["confirmed"]));
    expect(chain.exists(proposal.upload)).toBe(false);
  });

  it(
    "executes only with the approved bytes in the upload",
    async () => {
      const { chain, vault, uploader, alice, context, encrypting } = await world();
      const reading = { vault: vault.address, floor: 0 };
      // 1. Two records for one upload address. The vault approves the first.
      const encryption = await encrypting([alice]);
      const approved = await createKeyRecord(context, encryption);
      const other = await createKeyRecord(context, encryption);
      const draft = Uint8Array.from(approved.record);
      const pending = publishKeyRecordInstructions(context, {
        vault: vault.address,
        wallet,
        holders: addresses([alice]),
        ...approved,
        record: draft,
      });
      // 2. A change of the input after the call reaches no check and no hash.
      draft.set(other.record);
      const instructions = await pending;
      // 3. No upload, then the bytes of the other record. The program refuses
      //    both and writes no record.
      await expect(chain.send(vault, instructions, [vault])).rejects.toThrow(RECORD_HASH_MISMATCH);
      await chain.run(uploader, other.plan);
      await expect(chain.send(vault, instructions, [vault])).rejects.toThrow(RECORD_HASH_MISMATCH);
      expect(await fetchCurrentKeyRecord(context, reading)).toBeUndefined();
      // 4. The vault reclaims the upload, and the approved bytes then publish.
      const abandoned = { vault: vault.address, upload: other.upload };
      await chain.send(vault, await closeKeyRecordUploadInstructions(context, abandoned), [vault]);
      await chain.run(uploader, approved.plan);
      await chain.send(vault, instructions, [vault]);
      expect(await fetchCurrentKeyRecord(context, reading)).toEqual({
        wallet,
        record: decodeKeyRecord(approved.record),
      });
      // 5. An approver that names a Squads wallet refuses a rotation of the
      //    record stored with no member check.
      const rotation = { ...(await encrypting([alice])), rotator: alice.member, floor: 0 };
      const next = await rotatedKeyRecord({ ...context, prover: unverified }, rotation);
      const squads = { kind: "squadsV4", settings: uploader.address } as const;
      const renamed = { vault: vault.address, holders: addresses([alice]), ...next };
      expect(
        await refusal(() => publishKeyRecordInstructions(context, { ...renamed, wallet: squads })),
      ).toBe("WalletMismatch");
      expect(await publishKeyRecordInstructions(context, { ...renamed, wallet })).toHaveLength(3);
    },
    PROVING_TIMEOUT,
  );

  it(
    "creates for a registered vault only with its nullifier secret",
    async () => {
      const { chain, vault, alice, context, encrypting, publish } = await world();
      const reading = { vault: vault.address, floor: 0 };
      // 1. The vault has a registry entry and no record.
      const keypair = ShieldedKeypair.generate();
      const register = await getRegisterInstructionAsync({
        owner: vault.address,
        nullifierPublicKey: keypair.nullifierPublicKey(),
        viewingPublicKey: keypair.viewingPublicKey().toBytes(),
      });
      await chain.send(vault, [register], [vault]);

      // 2. A create with no nullifier secret, or with another one, refuses at
      //    the create, ahead of the upload.
      const fresh = await encrypting([alice]);
      expect(await refusal(() => createKeyRecord(context, fresh))).toBe("RegistryMismatch");
      const other = { ...fresh, nullifier: ShieldedKeypair.generate().nullifierKey() };
      expect(await refusal(() => createKeyRecord(context, other))).toBe("RegistryMismatch");
      // 3. A create with the registered nullifier secret publishes at epoch 0.
      const kept = { ...(await encrypting([alice])), nullifier: keypair.nullifierKey() };
      await publish(await createKeyRecord(context, kept), [alice]);
      expect((await fetchCurrentKeyRecord(context, reading))?.record.oldKeys).toHaveLength(0);
    },
    PROVING_TIMEOUT,
  );

  it(
    "destroys the recovered secrets of a rotation on every path",
    async () => {
      const { alice, context, encrypting, create } = await world();
      await create([alice]);
      const stubbed = { ...context, prover: unverified };
      // `encryptRecord` never destroys the nullifier key of `previous`. Each call
      // counted here destroys the recovered secrets.
      const destroyed = vi.spyOn(NullifierKey.prototype, "destroy");
      // 1. The rotation refuses an unregistered holder after the recover.
      const rotation = { ...(await encrypting([alice])), rotator: alice.member, floor: 0 };
      const stranger = (await generateKeyPairSigner()).address;
      const refused = { ...rotation, holders: [stranger] };
      expect(await refusal(() => rotatedKeyRecord(stubbed, refused))).toBe("ViewingKeyMismatch");
      expect(destroyed).toHaveBeenCalledTimes(1);
      // 2. A rotation that completes.
      await rotatedKeyRecord(stubbed, rotation);
      expect(destroyed).toHaveBeenCalledTimes(2);
      destroyed.mockRestore();
    },
    PROVING_TIMEOUT,
  );

  it(
    "destroys the secrets of `withRecordKeys` after `use`, a failure included",
    async () => {
      const { vault, alice, context, encrypting, publish, create } = await world();
      await create([alice]);
      const rotation = { ...(await encrypting([alice])), rotator: alice.member, floor: 0 };
      await publish(await rotatedKeyRecord(context, rotation), [alice]);
      const reading = { vault: vault.address, floor: 1, member: alice.member };
      const nullifier = vi.spyOn(NullifierKey.prototype, "destroy");
      const viewing = vi.spyOn(ViewingKey.prototype, "destroy");
      try {
        // 1. `use` reads live secrets. The result and the epoch come back.
        const used = await withRecordKeys(context, reading, async ({ record, secrets }) => {
          expect(nullifier).not.toHaveBeenCalled();
          expect(viewing).not.toHaveBeenCalled();
          return bytesEqual(secrets.viewing.publicKey().toBytes(), record.sharedViewingPubkey);
        });
        expect(used).toEqual({ result: true, epoch: 1 });
        // The current key and the one key of the history.
        expect(viewing).toHaveBeenCalledTimes(2);
        expect(nullifier).toHaveBeenCalledTimes(1);
        // 2. A failure of `use` leaves the caller with no live secret.
        const failing = withRecordKeys(context, reading, () => Promise.reject(new Error("use")));
        await expect(failing).rejects.toThrow("use");
        expect(viewing).toHaveBeenCalledTimes(4);
        expect(nullifier).toHaveBeenCalledTimes(2);
        // 3. A refused read runs no `use`.
        const use = vi.fn();
        const stale = { ...reading, floor: 2 };
        expect(await refusal(() => withRecordKeys(context, stale, use))).toBe("StaleEpoch");
        expect(use).not.toHaveBeenCalled();
      } finally {
        nullifier.mockRestore();
        viewing.mockRestore();
      }
    },
    PROVING_TIMEOUT,
  );

  it("refuses a holder set no record can list ahead of each chain read", async () => {
    const { chain, alice, context, encrypting } = await world(unverified);
    const creation = await encrypting([alice]);
    const rotation = { ...creation, rotator: alice.member, floor: 0 };
    const reads = chain.commitments.length;
    const { holder } = alice.member;
    const tooMany = await Promise.all(
      Array.from({ length: MAX_HOLDERS + 1 }, async () => (await generateKeyPairSigner()).address),
    );
    for (const [holders, message] of [
      [[], "holder count"],
      [tooMany, "holder count"],
      [[holder, holder], "duplicate holder"],
    ] as const) {
      await expect(rotatedKeyRecord(context, { ...rotation, holders })).rejects.toThrow(
        new RangeError(message),
      );
      await expect(createKeyRecord(context, { ...creation, holders })).rejects.toThrow(
        new RangeError(message),
      );
    }
    // No account read ran, the rotation fetched and opened no record.
    expect(chain.commitments).toHaveLength(reads);
  });

  it(
    "refuses a create for a vault with a record and copies the input of a rotation",
    async () => {
      const { alice, bob, context, encrypting, create } = await world();
      await create([alice]);
      const prover = vi.fn(unverified);
      const counted = { ...context, prover };
      // 1. A create ahead of the prover and the rent read.
      const rent = vi.spyOn(context.client, "getMinimumBalance");
      const again = await encrypting([alice]);
      expect(await refusal(() => createKeyRecord(counted, again))).toBe("HistoryMismatch");
      expect(prover).not.toHaveBeenCalled();
      expect(rent).not.toHaveBeenCalled();
      // 2. A change of the input after the call reaches no check. A rotation
      //    adds a holder.
      const adding = { ...(await encrypting([alice, bob])), rotator: alice.member, floor: 0 };
      const draft = { ...adding, holders: [...adding.holders] };
      const pending = rotatedKeyRecord(counted, draft);
      draft.vault = bob.signer.address;
      draft.holders[0] = bob.signer.address;
      const { record } = await pending;
      expect(prover).toHaveBeenCalledOnce();
      expect(
        decodeKeyRecord(record)
          .entries.map((entry) => entry.holder)
          .sort(),
      ).toEqual([...adding.holders].sort());
    },
    PROVING_TIMEOUT,
  );

  it("requires a prover for a create and a proof for a publication", async () => {
    const { vault, alice, context, encrypting } = await world(unverified);
    const { rpc, client } = context;
    // @ts-expect-error `EncryptContext` requires a prover.
    await expect(createKeyRecord({ rpc, client }, await encrypting([alice]))).rejects.toThrow();
    const { upload, record } = await createKeyRecord(context, await encrypting([alice]));
    const publication = {
      vault: vault.address,
      wallet,
      upload,
      record,
      holders: addresses([alice]),
    };
    // @ts-expect-error a publication requires a proof.
    await expect(publishKeyRecordInstructions(context, publication)).rejects.toThrow(
      new RangeError("proof length"),
    );
  });

  it("refuses an invalid proof ahead of the upload plan and zeroes the witness", async () => {
    for (const bad of [
      new Uint8Array(1),
      "x".repeat(192) as unknown as Uint8Array,
      { length: 192 } as unknown as Uint8Array,
    ]) {
      let seen: Witness | undefined;
      const { context, encrypting, alice } = await world(async (_record, witness) => {
        seen = witness;
        return bad;
      });
      const rent = vi.spyOn(context.client, "getMinimumBalance");
      await expect(createKeyRecord(context, await encrypting([alice]))).rejects.toThrow(
        new RangeError("proof length"),
      );
      expect(rent).not.toHaveBeenCalled();
      const secrets = Object.values(seen!);
      expect(secrets).toHaveLength(4);
      expect(secrets.every((secret) => secret.every((byte) => byte === 0))).toBe(true);
    }
  });

  it("zeroes the witness when the prover fails", async () => {
    let seen: Witness | undefined;
    const { context, encrypting, alice } = await world(async (_record, witness) => {
      seen = witness;
      throw new Error("prover is down");
    });
    await expect(createKeyRecord(context, await encrypting([alice]))).rejects.toThrow(
      "prover is down",
    );
    const secrets = Object.values(seen!);
    expect(secrets).toHaveLength(4);
    expect(secrets.every((secret) => secret.every((byte) => byte === 0))).toBe(true);
  });

  it("builds the publication from the bytes it read at the call", async () => {
    const { vault, uploader, alice, context, encrypting } = await world(unverified);
    const proposal = await createKeyRecord(context, await encrypting([alice]));
    const publication = { ...proposal, vault: vault.address, holders: addresses([alice]), wallet };
    const expected = await publishKeyRecordInstructions(context, publication);
    // A `Buffer` cuts views, not copies, and a decode of it shares the bytes.
    const [record, proof] = [Buffer.from(proposal.record), Buffer.from(proposal.proof)];
    const named = { ...wallet };
    const pending = publishKeyRecordInstructions(context, {
      ...publication,
      record,
      proof,
      wallet: named,
    });
    record[record.length - 1]! ^= 1;
    proof.fill(1);
    Object.assign(named, { kind: "squadsV4", settings: uploader.address });
    const built = await pending;
    expect(built).toEqual(expected);
    const publish = built.find(({ programAddress }) => programAddress === STORAGE_PROGRAM_ADDRESS);
    expect(Buffer.from(publish!.data!.subarray(1, 33))).toEqual(
      createHash("sha256").update(proposal.record).digest(),
    );
  });

  it("names the given payer in the publication", async () => {
    const { vault, uploader, alice, context, encrypting } = await world(unverified);
    const proposal = await createKeyRecord(context, await encrypting([alice]));
    const publication = { vault: vault.address, wallet, holders: addresses([alice]), ...proposal };
    const payers = async (payer?: Address) => {
      const instructions = await publishKeyRecordInstructions(context, { ...publication, payer });
      const publish = instructions.find(
        ({ programAddress }) => programAddress === STORAGE_PROGRAM_ADDRESS,
      );
      return publish?.accounts?.[0]?.address;
    };
    expect(await payers(uploader.address)).toBe(uploader.address);
    expect(await payers()).toBe(vault.address);
  });
});

describe("account creation", () => {
  it(
    "creates the upload and the review account at addresses with lamports",
    async () => {
      const { chain, vault, uploader, alice, context, encrypting, publish } = await world();
      const proposal = await createKeyRecord(context, await encrypting([alice]));
      // 1. Both addresses are public ahead of their accounts. One lamport is
      //    under the rent, the other amount is above it.
      const review = await reviewOf(proposal.upload);
      chain.svm.airdrop(proposal.upload, lamports(1n));
      chain.svm.airdrop(review, lamports(1_000_000_000n));
      // 2. The review plan and the upload plan both pass, and the record publishes.
      await chain.run(uploader, proposal.review!);
      const reading = { vault: vault.address, floor: 0 };
      const reviewing = { ...reading, upload: proposal.upload, member: alice.member };
      expect(await fetchProposedKeyRecord(context, reviewing)).toEqual(proposal.record);
      await publish(proposal, [alice]);
      expect((await fetchCurrentKeyRecord(context, reading))?.record).toEqual(
        decodeKeyRecord(proposal.record),
      );
    },
    PROVING_TIMEOUT,
  );

  it("sends the bytes of the call after a change of the returned record", async () => {
    const { chain, vault, uploader, alice, context, encrypting } = await world(unverified);
    const proposal = await createKeyRecord(context, await encrypting([alice]));
    const sent = Uint8Array.from(proposal.record);
    proposal.record.fill(0);
    await chain.run(uploader, proposal.review!);
    await chain.run(uploader, proposal.plan);
    const reviewing = { vault: vault.address, floor: 0, upload: proposal.upload };
    expect(await fetchProposedKeyRecord(context, { ...reviewing, member: alice.member })).toEqual(
      sent,
    );
    const upload = chain.svm.getAccount(proposal.upload);
    if (!upload.exists) throw new Error("upload is missing");
    expect(upload.data.subarray(Number(RECORD_META_DATA_SIZE))).toEqual(sent);
  });
});

describe("review copy", () => {
  it("opens a sealed review copy with its shared viewing key", () => {
    const [shared, other] = [ViewingKey.generate(), ViewingKey.generate()];
    // More bytes than one call takes as arguments.
    const bytes = crypto.getRandomValues(new Uint8Array(65_536));
    const large = Uint8Array.from({ length: 300_000 }, (_, index) => bytes[index % bytes.length]!);
    const copy = sealReview(large, shared.publicKey().toBytes());
    expect(copy).toHaveLength(33 + large.length);
    expect(bytesEqual(copy.subarray(33), large)).toBe(false);
    expect(bytesEqual(openReview(copy, shared), large)).toBe(true);
    expect(bytesEqual(openReview(copy, other), large)).toBe(false);
    // Two copies of the same bytes share no ephemeral key.
    expect(bytesEqual(sealReview(large, shared.publicKey().toBytes()), copy)).toBe(false);
    expect(() => openReview(copy.subarray(0, 33), shared)).toThrow(
      new Refusal("InvalidRecordAccount"),
    );
  });

  it("reads the plain review copy of a create", async () => {
    const { chain, vault, uploader, alice, bob, context, encrypting } = await world(unverified);
    const proposal = await createKeyRecord(context, await encrypting([alice]));
    await chain.run(uploader, proposal.review!);
    const stored = chain.svm.getAccount(await reviewOf(proposal.upload));
    if (!stored.exists) throw new Error("review account is missing");
    expect(stored.data.subarray(Number(RECORD_META_DATA_SIZE))).toEqual(proposal.record);
    // A member with no entry in the proposed record reads the plain copy too.
    const reviewing = { vault: vault.address, floor: 0, upload: proposal.upload };
    for (const { member } of [alice, bob]) {
      expect(await fetchProposedKeyRecord(context, { ...reviewing, member })).toEqual(
        proposal.record,
      );
    }
  });

  describe("of a rotation", () => {
    let rotated: Awaited<ReturnType<typeof world>> & { proposal: Proposal };
    /** alice and bob hold epoch 0, the proposed rotation keeps alice alone. */
    beforeAll(async () => {
      const created = await world();
      const { chain, uploader, alice, bob, context, encrypting, create } = created;
      await create([alice, bob]);
      const rotation = { ...(await encrypting([alice])), rotator: alice.member, floor: 0 };
      const proposal = await rotatedKeyRecord({ ...context, prover: unverified }, rotation);
      await chain.run(uploader, proposal.review!);
      rotated = { ...created, proposal };
    }, PROVING_TIMEOUT);
    const reviewing = () => ({
      vault: rotated.vault.address,
      floor: 0,
      upload: rotated.proposal.upload,
    });

    it("reads the review copy of a rotation as a current holder", async () => {
      const { chain, alice, bob, context, proposal } = rotated;
      const stored = chain.svm.getAccount(await reviewOf(proposal.upload));
      if (!stored.exists) throw new Error("review account is missing");
      const copy = stored.data.subarray(Number(RECORD_META_DATA_SIZE));
      expect(copy).toHaveLength(33 + proposal.record.length);
      expect(bytesEqual(copy.subarray(33), proposal.record)).toBe(false);
      // bob holds the current record and has no entry in the proposed one.
      for (const { member } of [alice, bob]) {
        expect(await fetchProposedKeyRecord(context, { ...reviewing(), member })).toEqual(
          proposal.record,
        );
      }
      // The read applies no holder set, the wallet members can differ from
      // the holders of the current record.
      const drifted = { ...reviewing(), member: bob.member, holders: addresses([alice]) };
      expect(await fetchProposedKeyRecord(context, drifted)).toEqual(proposal.record);
      expect(await refusal(() => fetchProposedKeyRecord(context, { ...drifted, floor: 1 }))).toBe(
        "StaleEpoch",
      );
    });

    it("refuses the review copy to a holder with no entry", async () => {
      const { chain, context } = rotated;
      const { member } = await chain.person();
      expect(await refusal(() => fetchProposedKeyRecord(context, { ...reviewing(), member }))).toBe(
        "NoEntry",
      );
    });
  });

  it("refuses an upload with no review account", async () => {
    const { chain, vault, uploader, alice, context, encrypting } = await world(unverified);
    const proposal = await createKeyRecord(context, await encrypting([alice]));
    const reviewing = { vault: vault.address, floor: 0, member: alice.member };
    // No account, then an account of the System program with lamports.
    for (const upload of [proposal.upload, uploader.address]) {
      chain.svm.airdrop(await reviewOf(upload), lamports(1n));
      expect(await refusal(() => fetchProposedKeyRecord(context, { ...reviewing, upload }))).toBe(
        "InvalidRecordAccount",
      );
    }
  });

  it("fails the proposal check for a changed review copy", async () => {
    const { chain, vault, uploader, alice, context, encrypting } = await world(unverified);
    const proposal = await createKeyRecord(context, await encrypting([alice]));
    await chain.run(uploader, proposal.review!);
    const publication = { vault: vault.address, wallet, holders: addresses([alice]), ...proposal };
    const proposed = await publishKeyRecordInstructions(context, publication);
    // 1. One changed bit of the copy. The bytes still decode as a record.
    const review = chain.svm.getAccount(await reviewOf(proposal.upload));
    if (!review.exists) throw new Error("review account is missing");
    const data = Uint8Array.from(review.data);
    data[data.length - 1]! ^= 1;
    chain.svm.setAccount({ ...review, data });
    const reviewing = { vault: vault.address, floor: 0, upload: proposal.upload };
    const record = await fetchProposedKeyRecord(context, { ...reviewing, member: alice.member });
    expect(record).not.toEqual(proposal.record);
    // 2. The publication of the read bytes names another hash.
    const rebuilt = await publishKeyRecordInstructions(context, { ...publication, record });
    expect(await refusal(async () => checkProposedInstructions({ rebuilt, proposed }))).toBe(
      "ProposalMismatch",
    );
    const same = await publishKeyRecordInstructions(context, publication);
    checkProposedInstructions({ rebuilt: same, proposed });
  });

  it("returns no review plan for a create with a supplied nullifier", async () => {
    const { chain, vault, alice, context, encrypting } = await world(unverified);
    expect((await createKeyRecord(context, await encrypting([alice]))).review).toBeDefined();
    const keypair = ShieldedKeypair.generate();
    const register = await getRegisterInstructionAsync({
      owner: vault.address,
      nullifierPublicKey: keypair.nullifierPublicKey(),
      viewingPublicKey: keypair.viewingPublicKey().toBytes(),
    });
    await chain.send(vault, [register], [vault]);
    const kept = { ...(await encrypting([alice])), nullifier: keypair.nullifierKey() };
    expect((await createKeyRecord(context, kept)).review).toBeUndefined();
  });

  it("closes the review account to the uploader", async () => {
    const { chain, vault, uploader, alice, context, encrypting } = await world(unverified);
    const proposal = await createKeyRecord(context, await encrypting([alice]));
    await chain.run(uploader, proposal.review!);
    const review = await reviewOf(proposal.upload);
    const expected = chain.balance(uploader.address) + chain.balance(review);
    const closing = { upload: proposal.upload, uploader };
    // The vault pays the fee, the uploader signs as the record authority.
    await chain.send(vault, await closeKeyRecordReviewInstructions(closing));
    expect(chain.exists(review)).toBe(false);
    expect(chain.balance(uploader.address)).toBe(expected);
    const reviewing = { vault: vault.address, floor: 0, upload: proposal.upload };
    expect(
      await refusal(() => fetchProposedKeyRecord(context, { ...reviewing, member: alice.member })),
    ).toBe("InvalidRecordAccount");
  });
});
