/** A wallet member and the vault secrets it recovers from a key record. */
import type { TransactionSigner } from "@solana/kit";
import type {
  MlKemKeypair,
  ShieldedKeypair,
  ViewingKey,
} from "@heliuslabs/spr/keypair";

import {
  recoverSharedSecrets,
  type KeyRecipient,
  type KeyRecord,
  type SharedSecrets,
} from "../keyRecord.js";
import { SIGNER_KEM_SCHEME } from "../viewingScheme.js";

/** A wallet member: its Solana signer and its shielded keypair. */
export interface Member {
  readonly signer: TransactionSigner;
  readonly shieldedKeypair: ShieldedKeypair;
}

export function memberFromShieldedKeypair(
  shieldedKeypair: ShieldedKeypair,
): Member {
  return { signer: shieldedKeypair.toSolanaSigner(), shieldedKeypair };
}

/**
 * The ML-KEM-1024 key a member decrypts its key record entry with, derived from
 * its own keypair. The caller destroys it.
 */
export function deriveMemberKemKeypair(member: Member): MlKemKeypair {
  const v2Keys = member.shieldedKeypair.v2();
  if (v2Keys === undefined) {
    throw new Error("the member's keypair has no V2 keys");
  }
  const viewRoot = v2Keys.viewRoot();
  try {
    return viewRoot.mlKemKeypair(SIGNER_KEM_SCHEME);
  } finally {
    viewRoot.destroy();
  }
}

function withMemberKemKeypair<Output>(
  member: Member,
  action: (kemKeypair: MlKemKeypair) => Output,
): Output {
  const kemKeypair = deriveMemberKemKeypair(member);
  try {
    return action(kemKeypair);
  } finally {
    kemKeypair.destroy();
  }
}

/** `member` as a key record recipient: its signer address and ML-KEM public key. */
export function memberToKeyRecipient(member: Member): KeyRecipient {
  return withMemberKemKeypair(member, (kemKeypair) => ({
    signer: member.signer.address,
    kemPublicKey: kemKeypair.publicKey(),
  }));
}

/** The shared secrets of `record`, decrypted with `member`'s own ML-KEM key. */
export function recoverMemberSharedSecrets(
  record: KeyRecord,
  member: Member,
): SharedSecrets {
  return withMemberKemKeypair(member, (kemKeypair) =>
    recoverSharedSecrets(record, member.signer.address, kemKeypair),
  );
}

/** The shared secrets and every viewing key of a key record, current first. */
export interface VaultSecrets {
  readonly record: KeyRecord;
  readonly sharedSecrets: SharedSecrets;
  readonly viewingKeys: ViewingKey[];
}

export function destroySharedSecrets(sharedSecrets: SharedSecrets): void {
  sharedSecrets.viewingKey.destroy();
  sharedSecrets.nullifierKey.destroy();
}

/** Destroys the shared secrets and every viewing key of `vaultSecrets`. */
export function destroyVaultSecrets(
  vaultSecrets: Pick<VaultSecrets, "sharedSecrets" | "viewingKeys">,
): void {
  destroySharedSecrets(vaultSecrets.sharedSecrets);
  vaultSecrets.viewingKeys.forEach((viewingKey) => viewingKey.destroy());
}
