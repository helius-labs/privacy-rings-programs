/** The first key record and the next one of a rotation, for any wallet. */
import type { Address } from "@solana/kit";
import { MlKemPublicKey, ViewingKey } from "@heliuslabs/spr/keypair";

import {
  buildKeyRecord,
  checkKeyHistory,
  generateNullifierKey,
  recoverOldViewingKeys,
  type KeyRecipient,
  type KeyRecord,
  type SharedSecrets,
} from "../keyRecord.js";
import {
  destroySharedSecrets,
  recoverMemberSharedSecrets,
  type Member,
} from "./member.js";

/**
 * Key record 0 for `recipients`: a new shared viewing key and nullifier
 * secret, encrypted to each recipient. The secrets are destroyed afterwards;
 * recipients recover them from the record.
 */
export function createKeyRecord(
  input: Readonly<{
    accountId: Address;
    recipients: readonly KeyRecipient[];
  }>,
): KeyRecord {
  const sharedSecrets: SharedSecrets = {
    viewingKey: ViewingKey.generate(),
    nullifierKey: generateNullifierKey(),
  };
  try {
    return buildKeyRecord({
      accountId: input.accountId,
      epoch: 0n,
      secrets: sharedSecrets,
      previousViewingKeys: [],
      recipients: input.recipients,
    });
  } finally {
    destroySharedSecrets(sharedSecrets);
  }
}

/**
 * The key record after `previousRecord` for `recipients`: `rotator` recovers
 * the current secrets, then a new shared viewing key and the unchanged
 * nullifier secret are encrypted to the recipients, with every old viewing key.
 */
export function rotateKeyRecord(
  input: Readonly<{
    accountId: Address;
    previousRecord: KeyRecord;
    rotator: Member;
    recipients: readonly KeyRecipient[];
  }>,
): KeyRecord {
  const { previousRecord } = input;
  const currentSharedSecrets = recoverMemberSharedSecrets(
    previousRecord,
    input.rotator,
  );
  const nextSharedSecrets: SharedSecrets = {
    viewingKey: ViewingKey.generate(),
    nullifierKey: currentSharedSecrets.nullifierKey,
  };
  let previousViewingKeys: ViewingKey[] = [];
  try {
    previousViewingKeys = recoverOldViewingKeys(
      previousRecord,
      currentSharedSecrets.viewingKey,
    );
    const rotatedRecord = buildKeyRecord({
      accountId: input.accountId,
      epoch: previousRecord.epoch + 1n,
      secrets: nextSharedSecrets,
      previousViewingKeys: [
        ...previousViewingKeys,
        currentSharedSecrets.viewingKey,
      ],
      recipients: input.recipients,
    });
    checkKeyHistory(rotatedRecord, previousRecord);
    return rotatedRecord;
  } finally {
    previousViewingKeys.forEach((viewingKey) => viewingKey.destroy());
    nextSharedSecrets.viewingKey.destroy();
    destroySharedSecrets(currentSharedSecrets);
  }
}

/**
 * The recipients of `previousRecord`'s signers that stay, with the KEM keys of
 * their previous entries. `checkKeyHistory` requires a kept signer's KEM key to
 * be unchanged, so a rotator cannot swap it.
 */
export function extractKeptKeyRecipients(
  previousRecord: KeyRecord,
  keptSigners: readonly Address[],
): KeyRecipient[] {
  return keptSigners.map((signer) => {
    const entry = previousRecord.entries.find(
      (candidate) => candidate.signer === signer,
    );
    if (entry === undefined) {
      throw new Error(
        `kept signer ${signer} has no entry in the previous record`,
      );
    }
    return {
      signer,
      kemPublicKey: MlKemPublicKey.fromBytes(entry.kemPublicKey),
    };
  });
}
