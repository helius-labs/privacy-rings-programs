/**
 * The checks an approver runs before co-signing a Register or Rotate, for any
 * wallet: the proposed key record and the proposed instructions.
 */
import type { Address, Instruction } from "@solana/kit";
import type { SprClient } from "@heliuslabs/spr/client";

import { bytesEqual } from "../bytes.js";
import {
  checkKeyHistory,
  encodeKeyRecord,
  type KeyRecord,
} from "../keyRecord.js";
import { checkUploadedRecord } from "../record/storage.js";
import {
  fetchPublishedKeyRecord,
  type KeyRecordPublication,
} from "../record/keyRecordStorage.js";

/**
 * Checks a proposed key record against the vault's accounts: the upload at
 * `upload` is frozen under the vault and holds exactly `record`, and `record`
 * extends the vault's published record, read through the vault's storage
 * pointer. Before Register there is none, so `record` must be epoch 0.
 * Returns the published record.
 */
export async function checkProposedKeyRecord(
  input: Readonly<{
    client: SprClient;
    accountId: Address;
    vault: Address;
    record: KeyRecord;
    uploadAddress: Address;
  }>,
): Promise<KeyRecordPublication | undefined> {
  const { record } = input;
  if (record.accountId !== input.accountId) {
    throw new Error(`the key record belongs to ${record.accountId}`);
  }
  await checkUploadedRecord(
    input.client.solanaRpc,
    input.vault,
    input.uploadAddress,
    encodeKeyRecord(record),
  );
  const publishedKeyRecord = await fetchPublishedKeyRecord(
    input.client,
    input.vault,
  );
  checkKeyHistory(record, publishedKeyRecord?.record);
  return publishedKeyRecord;
}

function instructionsEqual(
  expectedInstruction: Instruction,
  proposedInstruction: Instruction | undefined,
): boolean {
  if (
    proposedInstruction === undefined ||
    proposedInstruction.programAddress !== expectedInstruction.programAddress
  ) {
    return false;
  }
  const expectedAccounts = expectedInstruction.accounts ?? [];
  const proposedAccounts = proposedInstruction.accounts ?? [];
  if (expectedAccounts.length !== proposedAccounts.length) return false;
  const accountsMatch = expectedAccounts.every(
    (expectedAccount, accountIndex) =>
      expectedAccount.address === proposedAccounts.at(accountIndex)?.address &&
      expectedAccount.role === proposedAccounts.at(accountIndex)?.role,
  );
  return (
    accountsMatch &&
    bytesEqual(
      expectedInstruction.data ?? new Uint8Array(),
      proposedInstruction.data ?? new Uint8Array(),
    )
  );
}

/**
 * Throws unless `proposedInstructions` holds exactly the `expectedInstructions`
 * instructions, in order: the same programs, accounts, account roles and data.
 * Both lists are instructions as built. Instructions decompiled from a
 * transaction message have their account roles merged across the transaction
 * and may not match.
 */
export function checkInstructionsMatch(
  expectedInstructions: readonly Instruction[],
  proposedInstructions: readonly Instruction[],
): void {
  if (expectedInstructions.length !== proposedInstructions.length) {
    throw new Error(
      `expected ${expectedInstructions.length} instructions, got ${proposedInstructions.length}`,
    );
  }
  expectedInstructions.forEach((expectedInstruction, index) => {
    if (
      !instructionsEqual(expectedInstruction, proposedInstructions.at(index))
    ) {
      throw new Error(`instruction ${index} is not the expected instruction`);
    }
  });
}
