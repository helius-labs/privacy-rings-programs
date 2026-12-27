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
import { destroySecrets, recoverMemberSecrets, type Member } from "./member.js";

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
  const secrets: SharedSecrets = {
    viewingKey: ViewingKey.generate(),
    nullifierKey: generateNullifierKey(),
  };
  try {
    return buildKeyRecord({
      accountId: input.accountId,
      epoch: 0n,
      secrets,
      previousViewingKeys: [],
      recipients: input.recipients,
    });
  } finally {
    destroySecrets(secrets);
  }
}

/**
 * The key record after `record` for `recipients`: `rotator` recovers the
 * current secrets, then a new shared viewing key and the unchanged nullifier
 * secret are encrypted to the recipients, with every old viewing key.
 */
export function rotatedKeyRecord(
  input: Readonly<{
    accountId: Address;
    record: KeyRecord;
    rotator: Member;
    recipients: readonly KeyRecipient[];
  }>,
): KeyRecord {
  const { record } = input;
  const secrets = recoverMemberSecrets(record, input.rotator);
  const newSecrets: SharedSecrets = {
    viewingKey: ViewingKey.generate(),
    nullifierKey: secrets.nullifierKey,
  };
  let previousViewingKeys: ViewingKey[] = [];
  try {
    previousViewingKeys = recoverOldViewingKeys(record, secrets.viewingKey);
    const next = buildKeyRecord({
      accountId: input.accountId,
      epoch: record.epoch + 1n,
      secrets: newSecrets,
      previousViewingKeys: [...previousViewingKeys, secrets.viewingKey],
      recipients: input.recipients,
    });
    checkKeyHistory(next, record);
    return next;
  } finally {
    previousViewingKeys.forEach((key) => key.destroy());
    newSecrets.viewingKey.destroy();
    destroySecrets(secrets);
  }
}

/**
 * The recipients of `record`'s signers that stay, with the KEM keys of their
 * previous entries. `checkKeyHistory` requires a kept signer's KEM key to be
 * unchanged, so a rotator cannot swap it.
 */
export function keptRecipients(
  record: KeyRecord,
  kept: readonly Address[],
): KeyRecipient[] {
  return kept.map((key) => {
    const entry = record.entries.find((candidate) => candidate.signer === key);
    if (entry === undefined) {
      throw new Error(`kept signer ${key} has no entry in the previous record`);
    }
    return { key, kemPublicKey: MlKemPublicKey.fromBytes(entry.kemPublicKey) };
  });
}
