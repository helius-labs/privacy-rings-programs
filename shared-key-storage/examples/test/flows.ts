/**
 * The Squads flows the tests drive end to end. Each one is the sequence of
 * SDK and Squads calls that the scripts in `smart-account/` spell out step by
 * step; the tests use these shorthands so that one test reads as one scenario.
 */
import {
  createNoopSigner,
  type Address,
  type Instruction,
  type TransactionSigner,
} from "@solana/kit";
import type { SprClient } from "@heliuslabs/spr/client";

import {
  checkInstructionsMatch,
  checkMemberEntryDecrypts,
  checkProposedKeyRecord,
  createKeyRecord,
  extractKeptKeyRecipients,
  fetchCurrentKeyRecord,
  type KeyRecord,
  type Member,
  prepareKeyRecordUpload,
  type RecordUpload,
  rotateKeyRecord,
} from "@heliuslabs/shared-key-storage";
import {
  checkApprovers,
  type NewSigner,
} from "../helpers/smart-account/account.js";
import {
  nextSmartAccount,
  smartAccountCreateInstruction,
} from "../helpers/smart-account/create.js";
import { smartAccountAddress } from "../helpers/smart-account/program.js";
import type { SmartAccountSigner } from "../helpers/smart-account/program.js";
import { registerSmartAccountVaultInstruction } from "../helpers/smart-account/register.js";
import {
  checkRotationInstructions,
  rotateSmartAccountInstructions,
} from "../helpers/smart-account/rotate.js";

export interface CreatedSmartAccount {
  readonly settings: Address;
  readonly vault: Address;
  /** Record 0; Register writes it on chain. */
  readonly record: KeyRecord;
  /** The `createSmartAccount` instruction; the creator signs it. */
  readonly instruction: Instruction;
}

/** Create steps 3 and 4: key record 0 and the `createSmartAccount` instruction. */
export async function createSmartAccount(
  input: Readonly<{
    client: SprClient;
    creator: TransactionSigner;
    signers: readonly NewSigner[];
    threshold: number;
  }>,
): Promise<CreatedSmartAccount> {
  const account = await nextSmartAccount(input.client);
  const record = createKeyRecord({
    accountId: account.settings,
    recipients: input.signers,
  });
  const instruction = await smartAccountCreateInstruction({
    creator: input.creator,
    account,
    signers: input.signers,
    threshold: input.threshold,
  });
  return {
    settings: account.settings,
    vault: account.vault,
    record,
    instruction,
  };
}

/**
 * For an approver, before it co-signs a Register: the SDK's record and entry
 * checks, then the Register instruction built again and compared.
 */
export async function checkRegistration(
  input: Readonly<{
    client: SprClient;
    settings: Address;
    record: KeyRecord;
    upload: Address;
    member: Member;
    approvers: readonly Address[];
    proposed: readonly Instruction[];
  }>,
): Promise<void> {
  await checkProposedKeyRecord({
    client: input.client,
    accountId: input.settings,
    vault: await smartAccountAddress(input.settings),
    record: input.record,
    uploadAddress: input.upload,
  });
  checkMemberEntryDecrypts(input.record, input.member);
  const expected = await registerSmartAccountVaultInstruction({
    client: input.client,
    settings: input.settings,
    approvers: input.approvers.map((approver) => createNoopSigner(approver)),
    record: input.record,
    upload: input.upload,
  });
  checkInstructionsMatch([expected], input.proposed);
}

export interface SmartAccountRotation {
  readonly record: KeyRecord;
  /** Send these upload transactions before the final atomic transaction. */
  readonly upload: RecordUpload;
  /**
   * In order: the registry `update_keys` and the publication of the uploaded
   * record, which closes the previous record, then the settings change, if
   * any.
   */
  readonly instructions: readonly Instruction[];
}

/**
 * Rotate steps 2 to 5 for a registered vault: the new record from the
 * published one, its upload and the Rotate instructions. `keep` lists the
 * current signers that stay, whose KEM keys come from the published record;
 * `add` lists new signers with their KEM keys.
 */
export async function rotateSmartAccount(
  input: Readonly<{
    client: SprClient;
    settings: Address;
    rotator: Member;
    payer: TransactionSigner;
    approvers: readonly TransactionSigner[];
    keep: readonly Address[];
    add: readonly NewSigner[];
    threshold: number;
  }>,
): Promise<SmartAccountRotation> {
  const current = await checkApprovers(
    input.client,
    input.settings,
    input.approvers,
  );
  for (const signer of input.add) {
    if (current.signers.some((entry) => entry.key === signer.signer)) {
      throw new Error(`${signer.signer} is already a signer; list it in keep`);
    }
  }
  const vault = await smartAccountAddress(input.settings);
  const published = await fetchCurrentKeyRecord(
    input.client,
    input.settings,
    vault,
    current.signers.map((signer) => signer.key),
  );
  const kept: NewSigner[] = extractKeptKeyRecipients(
    published.record,
    input.keep,
  ).map((recipient) => {
    const signer = current.signers.find(
      (entry) => entry.key === recipient.signer,
    );
    if (signer === undefined) {
      throw new Error(`${recipient.signer} is not a current signer`);
    }
    return { ...recipient, permissions: signer.permissions };
  });
  const next: NewSigner[] = [...kept, ...input.add];
  const record = rotateKeyRecord({
    accountId: input.settings,
    previousRecord: published.record,
    rotator: input.rotator,
    recipients: next,
  });
  const upload = await prepareKeyRecordUpload({
    vault,
    payer: input.payer,
    record,
  });
  const instructions = await rotateSmartAccountInstructions({
    settings: input.settings,
    current,
    approvers: input.approvers,
    rentPayer: input.rotator.signer,
    record,
    upload: upload.address,
    predecessor: published.address,
    next: next.map(({ signer, permissions }) => ({
      key: signer,
      permissions,
    })),
    threshold: input.threshold,
  });
  return { record, upload, instructions };
}

/**
 * For an approver, before it co-signs a Rotate: the SDK's record check, the
 * Squads checks of the instructions, then its own entry if it stays or is
 * added. `keep`, `add` and `threshold` state the rotation the approver agrees
 * to.
 */
export async function checkRotation(
  input: Readonly<{
    client: SprClient;
    settings: Address;
    record: KeyRecord;
    upload: Address;
    member: Member;
    approvers: readonly Address[];
    rentPayer: Address;
    keep: readonly Address[];
    add: readonly SmartAccountSigner[];
    threshold: number;
    proposed: readonly Instruction[];
  }>,
): Promise<void> {
  const published = await checkProposedKeyRecord({
    client: input.client,
    accountId: input.settings,
    vault: await smartAccountAddress(input.settings),
    record: input.record,
    uploadAddress: input.upload,
  });
  await checkRotationInstructions({
    ...input,
    published,
  });
  const staying = [...input.keep, ...input.add.map(({ key }) => key)];
  if (staying.includes(input.member.signer.address)) {
    checkMemberEntryDecrypts(input.record, input.member);
  }
}
