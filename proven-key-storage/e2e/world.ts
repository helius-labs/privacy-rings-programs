/**
 * The test bodies of the key flow. They take the session as a parameter, so
 * the in-process chain and devnet run the same cases. Each flow is the
 * function of an example script, the refusals are built here.
 */

import {
  closeKeyRecordUploadInstructions,
  createKeyRecord,
  type Prover,
  rotatedKeyRecord,
  type Wallet,
} from "@heliuslabs/proven-key-storage";
import { getTransferSolInstruction } from "@solana-program/system";
import {
  type Address,
  type Instruction,
  createNoopSigner,
  fetchEncodedAccount,
  generateKeyPairSigner,
} from "@solana/kit";
import { expect, it } from "vitest";

import {
  AUDITOR,
  type Member,
  type Session,
  addresses,
  approve,
  ensureRegistered,
  fundVault,
  holderKey,
  publication,
  recipients,
  recordHolders,
  recoverAll,
  uploadRecord,
} from "../examples/common.js";
import {
  createSmartAccount as openSmartAccount,
  executeAsVault,
  readSmartAccount,
} from "../examples/helpers/smart-account.js";
import {
  createMultisig,
  memberChangeExecution,
  readMultisig,
  storeMemberChange,
  storeVaultTransaction,
  vaultExecution,
  vote,
} from "../examples/helpers/squads-v4.js";
import { errors } from "@sqds/multisig-kit";
import { close as closeSquadsV4 } from "../examples/squads-v4/close.js";
import { create as createSquadsV4 } from "../examples/squads-v4/create.js";
import { recover as recoverSquadsV4 } from "../examples/squads-v4/recover.js";
import { rotate as rotateSquadsV4 } from "../examples/squads-v4/rotate.js";
import { createSwig as openSwig, readSwig, signAsVault } from "../examples/helpers/swig.js";
import { close as closeSmartAccount } from "../examples/smart-account/close.js";
import { create as createSmartAccount } from "../examples/smart-account/create.js";
import { recover as recoverSmartAccount } from "../examples/smart-account/recover.js";
import { rotate as rotateSmartAccount } from "../examples/smart-account/rotate.js";
import { close as closeSwig } from "../examples/swig/close.js";
import { create as createSwig } from "../examples/swig/create.js";
import { recover as recoverSwig } from "../examples/swig/recover.js";
import { rotate as rotateSwig } from "../examples/swig/rotate.js";

/** The scripts of one wallet product and what a refusal case builds with. */
type Product = Readonly<{
  name: string;
  create(session: Session): Promise<Address>;
  rotate(session: Session, wallet: Address, floor?: number): Promise<number>;
  recover(session: Session, wallet: Address, floor?: number): Promise<number>;
  close(session: Session, wallet: Address, floor?: number): Promise<void>;
  /** A wallet of `members` with a funded vault and no record. */
  open(session: Session, members: readonly Member[]): Promise<Address>;
  read(
    session: Session,
    wallet: Address,
  ): Promise<{ vault: Address; wallet: Wallet; members: Member[] }>;
  /**
   * The vault runs `instructions`, approved by `by`. With `members` the
   * wallet changes its members in the same transaction.
   */
  execute(
    session: Session,
    input: Readonly<{
      wallet: Address;
      by: readonly Member[];
      instructions: readonly Instruction[];
      members?: readonly Member[];
    }>,
  ): Promise<unknown>;
  /** The refusal of Bob alone, by the wallet client or by the program. */
  tooFewApprovers: RegExp;
}>;

/** A custom program error, in the text of the in-process chain and of an RPC. */
const custom = (code: number) =>
  new RegExp(`Custom\\(${code}\\)|"Custom":"?${code}\\b|custom program error: #${code}\\b`);
/** The storage program refuses an upload other than the signed hash names. */
const RECORD_HASH_MISMATCH = custom(2);
/** The storage program refuses a proof that does not verify. */
const INVALID_PROOF = custom(8);
/** The storage program refuses a record with no entry for a wallet signer. */
const MEMBER_MISSING = custom(12);
const SWIG_PERMISSION_DENIED = custom(3006);
const SQUADS_INVALID_PROPOSAL_STATUS = custom(
  errors.SQUADS_MULTISIG_PROGRAM_ERROR__INVALID_PROPOSAL_STATUS,
);

export const WALLETS: readonly Product[] = [
  {
    name: "smart account",
    create: createSmartAccount,
    rotate: rotateSmartAccount,
    recover: recoverSmartAccount,
    close: closeSmartAccount,
    open: openSmartAccount,
    read: readSmartAccount,
    execute: async (session, { wallet, by, ...input }) =>
      session.send(await executeAsVault(session, { settings: wallet, approvers: by, ...input })),
    tooFewApprovers: /threshold is 2/,
  },
  {
    name: "squads v4",
    create: createSquadsV4,
    rotate: rotateSquadsV4,
    recover: recoverSquadsV4,
    close: closeSquadsV4,
    open: createMultisig,
    read: readMultisig,
    // Alice stores and executes. An execute with too few votes refuses.
    execute: async (session, { wallet: multisig, by, instructions, members }) => {
      const creator = session.alice;
      const stored = [
        ...(members ? [await storeMemberChange(session, { multisig, creator, members })] : []),
        await storeVaultTransaction(session, { multisig, creator, instructions }),
      ].map((transactionIndex) => ({ multisig, transactionIndex, executor: creator }));
      for (const approver of by) {
        for (const transaction of stored) await vote(session, { ...transaction, approver });
      }
      return session.send([
        ...(members ? [await memberChangeExecution(session, stored[0]!)] : []),
        await vaultExecution(session, stored.at(-1)!),
      ]);
    },
    tooFewApprovers: SQUADS_INVALID_PROPOSAL_STATUS,
  },
  {
    name: "swig",
    create: createSwig,
    rotate: rotateSwig,
    recover: recoverSwig,
    close: closeSwig,
    open: openSwig,
    read: readSwig,
    execute: async (session, { wallet, by, ...input }) =>
      session.send(await signAsVault(session, { swig: wallet, authority: by[0]!, ...input })),
    tooFewApprovers: SWIG_PERMISSION_DENIED,
  },
];

/** A proof of the right length that no program verifies. */
const unverified: Prover = async () => new Uint8Array(192);

/** The text of a failure with each cause, the form an RPC error needs. */
async function failure(run: () => Promise<unknown>): Promise<string> {
  const serialize = (value: unknown) =>
    JSON.stringify(value, (_key, field) => (typeof field === "bigint" ? `${field}` : field));
  try {
    await run();
    return "no failure";
  } catch (thrown) {
    const parts: string[] = [];
    for (let error = thrown; error !== undefined; error = (error as Error).cause) {
      parts.push(error instanceof Error ? error.message : serialize(error));
      if (error instanceof Error && "context" in error) parts.push(serialize(error.context));
      if (!(error instanceof Error)) break;
    }
    return parts.join(" | ");
  }
}

/** The cases of each wallet on the session `open` returns. */
export function cases(open: () => Promise<Session>, timeout: number) {
  it.each(WALLETS)(
    "$name creates, rotates with a membership change, recovers and closes",
    async (wallet) => {
      const session = await open();
      const { alice, bob, carol, dave } = session;
      const names = async () =>
        (await wallet.read(session, address)).members.map(({ name }) => name).sort();

      // 1. Create, then two rotations. Carol leaves and comes back.
      const address = await wallet.create(session);
      expect(await names()).toEqual(["Alice", "Bob", "Carol"]);
      expect(await wallet.rotate(session, address)).toBe(1);
      expect(await names()).toEqual(["Alice", "Bob", "Dave"]);
      expect(await wallet.recover(session, address, 1)).toBe(1);
      expect(await wallet.rotate(session, address, 1)).toBe(2);
      expect(await names()).toEqual(["Alice", "Bob", "Carol"]);

      // 2. The wallet changes its members with no rotation. A read with the
      //    wallet members refuses the record until the members return.
      const { vault } = await wallet.read(session, address);
      const nudge = getTransferSolInstruction({
        source: createNoopSigner(vault),
        destination: alice.signer.address,
        amount: 1n,
      });
      const change = async (members: readonly Member[]) =>
        wallet.execute(session, {
          wallet: address,
          by: [alice, bob],
          instructions: [nudge],
          members,
        });
      await change([alice, bob, dave]);
      await expect(wallet.recover(session, address, 2)).rejects.toMatchObject({
        code: "HolderSetMismatch",
      });
      await change([alice, bob, carol]);

      // 3. A floor above the epoch refuses, then the close.
      await expect(wallet.recover(session, address, 3)).rejects.toMatchObject({
        code: "StaleEpoch",
      });
      await wallet.close(session, address, 2);
    },
    timeout,
  );

  it.each(WALLETS)(
    "$name refuses a wrong record, proposal, approver set, upload and proof",
    async (wallet) => {
      const session = { ...(await open()), prover: unverified };
      const { alice, bob, carol, dave } = session;
      const members = [alice, bob, carol];
      const approvers = [alice, bob];
      for (const person of [...recipients(session, members), dave]) {
        await ensureRegistered(session, person);
      }
      const address = await wallet.open(session, members);
      const { vault, wallet: kind } = await wallet.read(session, address);
      await fundVault(session, vault);
      const encrypt = async (holders: readonly Member[]) =>
        createKeyRecord(session, {
          vault,
          holders: addresses(holders),
          uploader: alice.signer,
          upload: await generateKeyPairSigner(),
        });

      // 1. A record without the auditor, and one with a person more.
      const wrong = [[...recipients(session, members), dave], ...(AUDITOR ? [members] : [])];
      for (const holders of wrong) {
        const publishing = { vault, wallet: kind, members, proposal: await encrypt(holders) };
        await expect(publication(session, publishing)).rejects.toMatchObject({
          code: "HolderSetMismatch",
        });
      }

      // 2. Proposed instructions for another upload address.
      const proposal = await encrypt(recipients(session, members));
      const publishing = { vault, wallet: kind, members, proposal };
      const proposed = await publication(session, publishing);
      const other = { ...proposal, upload: (await generateKeyPairSigner()).address };
      const swapped = await publication(session, { ...publishing, proposal: other });
      await expect(
        approve(session, { ...publishing, approvers, proposed: swapped }),
      ).rejects.toMatchObject({ code: "ProposalMismatch" });
      await approve(session, { ...publishing, approvers, proposed });

      // 3. Bob alone does not approve for the wallet.
      const execute = async (by: readonly Member[]) =>
        wallet.execute(session, { wallet: address, by, instructions: proposed });
      expect(await failure(() => execute([bob]))).toMatch(wallet.tooFewApprovers);

      // 4. An execute ahead of the upload, then one with a proof that does
      //    not verify. The vault reclaims the upload.
      expect(await failure(() => execute(approvers))).toMatch(RECORD_HASH_MISMATCH);
      await uploadRecord(session, proposal);
      expect(await failure(() => execute(approvers))).toMatch(INVALID_PROOF);
      const reclaim = await closeKeyRecordUploadInstructions(session, {
        vault,
        upload: proposal.upload,
      });
      await wallet.execute(session, { wallet: address, by: approvers, instructions: reclaim });
      const reclaimed = await fetchEncodedAccount(session.rpc, proposal.upload, {
        commitment: "confirmed",
      });
      expect(reclaimed.exists).toBe(false);
    },
    timeout,
  );

  // The Squads programs are the binaries fetched from mainnet.
  it.each(WALLETS.filter(({ name }) => name !== "swig"))(
    "$name publishes a rotation only with an entry for each signer",
    async (wallet) => {
      const session = await open();
      const { alice, bob } = session;
      const address = await wallet.create(session);
      const { vault, wallet: kind } = await wallet.read(session, address);
      // 1. Bob rotates to a record with no entry for Carol.
      const members = [alice, bob];
      const proposal = await rotatedKeyRecord(session, {
        vault,
        holders: recordHolders(session, members),
        rotator: holderKey(bob),
        floor: 0,
        uploader: alice.signer,
        upload: await generateKeyPairSigner(),
      });
      const instructions = await publication(session, { vault, wallet: kind, members, proposal });
      await uploadRecord(session, proposal);
      const publishing = { wallet: address, by: [alice, bob], instructions };
      // 2. Carol is a signer when `publish` runs.
      expect(await failure(() => wallet.execute(session, publishing))).toMatch(MEMBER_MISSING);
      // 3. The wallet drops Carol in the same transaction, ahead of `publish`.
      await wallet.execute(session, { ...publishing, members });
      expect(await recoverAll(session, { vault, members, floor: 1 })).toBe(1);
    },
    timeout,
  );
}
