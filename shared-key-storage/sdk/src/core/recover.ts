/** Recover a member's vault secrets from a key record, for any wallet. */
import { recoverOldViewingKeys, type KeyRecord } from "../keyRecord.js";
import {
  destroyVaultSecrets,
  recoverMemberSharedSecrets,
  type Member,
  type VaultSecrets,
} from "./member.js";

/**
 * Recovers `member`'s shared secrets from `record`, and the viewing keys of
 * every previous epoch, current first. All of these secrets are encrypted
 * into the latest key record, including for newly added signers. Their keys
 * open UTXOs the vault received before a rotate; the SDK's wallet sync tries
 * every viewing key it holds on each of the vault's outputs.
 */
export function recoverVaultSecrets(
  record: KeyRecord,
  member: Member,
): VaultSecrets {
  const sharedSecrets = recoverMemberSharedSecrets(record, member);
  const viewingKeys = [sharedSecrets.viewingKey.clone()];
  try {
    viewingKeys.push(
      ...recoverOldViewingKeys(record, sharedSecrets.viewingKey).reverse(),
    );
  } catch (error) {
    destroyVaultSecrets({ sharedSecrets, viewingKeys });
    throw error;
  }
  return { record, sharedSecrets, viewingKeys };
}

/**
 * Checks that `member`'s entry in `record` decrypts to keys matching the record,
 * including every old viewing key.
 */
export function checkMemberEntryDecrypts(
  record: KeyRecord,
  member: Member,
): void {
  destroyVaultSecrets(recoverVaultSecrets(record, member));
}
