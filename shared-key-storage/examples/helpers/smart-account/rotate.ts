/** Rotate (design.md, flow 2) for a Squads smart account. */
import {
  createNoopSigner,
  type Address,
  type Instruction,
  type TransactionSigner,
} from "@solana/kit";
import type { SprClient } from "@heliuslabs/spr/client";

import {
  checkInstructionsMatch,
  compareAddresses,
  type KeyRecord,
  type KeyRecordPublication,
  updateKeyRecordInstructions,
} from "@heliuslabs/shared-key-storage";
import {
  checkSynchronousConsensus,
  executeSettingsTransactionSyncInstruction,
  executeTransactionSyncV2Instruction,
  rotationActions,
  smartAccountAddress,
  type Settings,
  type SmartAccountSigner,
} from "./program.js";
import { fetchSettings, sortedSigners } from "./account.js";

/**
 * The Rotate instructions of step 5, in order: Squads
 * `executeTransactionSyncV2` with the user registry `update_keys` and the
 * publication of the record at `upload`, which closes `predecessor`, then
 * Squads `executeSettingsTransactionSync` moving `current` to the `next`
 * signers and `threshold`, if that changes anything.
 *
 * They depend only on the input, so the rotator and every approver build the
 * same instructions. `next` must name exactly the record's signers.
 */
export async function rotateSmartAccountInstructions(
  input: Readonly<{
    settings: Address;
    /** The decoded Squads Settings account before the rotation. */
    current: Settings;
    approvers: readonly TransactionSigner[];
    /** Pays the Settings reallocation when the signer list grows. */
    rentPayer: TransactionSigner;
    record: KeyRecord;
    /** The Record account holding `record`, frozen under the vault. */
    upload: Address;
    /** The Record account of the key record this rotation replaces. */
    predecessor: Address;
    next: readonly SmartAccountSigner[];
    threshold: number;
  }>,
): Promise<Instruction[]> {
  const { record } = input;
  const next = sortedSigners(input.next);
  const recordSigners = record.entries
    .map((entry) => entry.signer)
    .sort(compareAddresses);
  if (
    next.length !== recordSigners.length ||
    next.some((signer, index) => signer.key !== recordSigners.at(index))
  ) {
    throw new Error("the new signers are not the key record's signers");
  }
  const vault = await smartAccountAddress(input.settings);
  const instructions: Instruction[] = [
    await executeTransactionSyncV2Instruction({
      settings: input.settings,
      approvers: input.approvers,
      inner: await updateKeyRecordInstructions({
        vault,
        record,
        uploadAddress: input.upload,
        predecessorAddress: input.predecessor,
      }),
    }),
  ];
  const actions = rotationActions(input.current, next, input.threshold);
  // A key-only rotate changes no settings; Squads rejects an empty list.
  if (actions.length > 0) {
    instructions.push(
      executeSettingsTransactionSyncInstruction({
        settings: input.settings,
        rentPayer: input.rentPayer,
        approvers: input.approvers,
        actions,
      }),
    );
  }
  return instructions;
}

/**
 * The Squads side of an approver's check before it co-signs a Rotate: the
 * approvers' sync consensus, the rotation it agrees to, and the instructions.
 * The approver checks the record and its own entry with the SDK
 * (`checkProposedKeyRecord`, `checkMemberEntryDecrypts`) first and passes the
 * `published` record that `checkProposedKeyRecord` returns.
 *
 * It builds the Rotate instructions itself and checks that `proposed` is
 * exactly those. That covers what the record check cannot see: the hash
 * written to the pointer, the record that is closed, where its rent goes, the
 * new signers' permissions and the threshold. The approver states the
 * rotation it agrees to, as `rotateSmartAccountInstructions` takes it: `keep`
 * lists the current signers that stay, `add` lists the new signers with their
 * permissions, and `threshold` is the new threshold. The record must name
 * exactly those signers, so a rotation that drops or adds anyone else is
 * rejected.
 *
 * `proposed` must hold every instruction of the transaction the approver
 * signs, as the rotator built them; an instruction left out is not checked.
 */
export async function checkRotationInstructions(
  input: Readonly<{
    client: SprClient;
    settings: Address;
    record: KeyRecord;
    upload: Address;
    /** What `checkProposedKeyRecord` returned: the record this rotation closes. */
    published: KeyRecordPublication | undefined;
    approvers: readonly Address[];
    rentPayer: Address;
    keep: readonly Address[];
    add: readonly SmartAccountSigner[];
    threshold: number;
    proposed: readonly Instruction[];
  }>,
): Promise<void> {
  const { published } = input;
  if (published === undefined) {
    throw new Error(`the vault of ${input.settings} has no key record`);
  }
  const current = await fetchSettings(input.client, input.settings);
  checkSynchronousConsensus(current, input.approvers);
  for (const signer of input.add) {
    if (current.signers.some((entry) => entry.key === signer.key)) {
      throw new Error(`${signer.key} is already a signer; list it in keep`);
    }
  }
  const kept = input.keep.map((key) => {
    const signer = current.signers.find((entry) => entry.key === key);
    if (signer === undefined) throw new Error(`${key} is not a current signer`);
    return signer;
  });
  // Throws unless the record names exactly the next signers.
  const expected = await rotateSmartAccountInstructions({
    settings: input.settings,
    current,
    approvers: input.approvers.map((approver) => createNoopSigner(approver)),
    rentPayer: createNoopSigner(input.rentPayer),
    record: input.record,
    upload: input.upload,
    predecessor: published.address,
    next: [...kept, ...input.add],
    threshold: input.threshold,
  });
  checkInstructionsMatch(expected, input.proposed);
}
