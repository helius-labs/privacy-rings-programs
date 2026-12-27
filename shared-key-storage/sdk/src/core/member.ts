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
  readonly keypair: ShieldedKeypair;
}

export function memberFromKeypair(keypair: ShieldedKeypair): Member {
  return { signer: keypair.toSolanaSigner(), keypair };
}

/**
 * The ML-KEM-1024 key a member opens its key record entry with, derived from
 * its own keypair. The caller destroys it.
 */
export function memberKemKeypair(member: Member): MlKemKeypair {
  const keys = member.keypair.v2();
  if (keys === undefined) {
    throw new Error("the member's keypair has no V2 keys");
  }
  const root = keys.viewRoot();
  try {
    return root.mlKemKeypair(SIGNER_KEM_SCHEME);
  } finally {
    root.destroy();
  }
}

/** `member` as a key record recipient: its signer address and ML-KEM public key. */
export function memberRecipient(member: Member): KeyRecipient {
  const kem = memberKemKeypair(member);
  try {
    return { key: member.signer.address, kemPublicKey: kem.publicKey() };
  } finally {
    kem.destroy();
  }
}

/** The shared secrets of `record`, opened with `member`'s own ML-KEM key. */
export function recoverMemberSecrets(
  record: KeyRecord,
  member: Member,
): SharedSecrets {
  const kem = memberKemKeypair(member);
  try {
    return recoverSharedSecrets(record, member.signer.address, kem);
  } finally {
    kem.destroy();
  }
}

/** The shared secrets and every viewing key of a key record, current first. */
export interface VaultSecrets {
  readonly record: KeyRecord;
  readonly secrets: SharedSecrets;
  readonly viewingKeys: ViewingKey[];
}

export function destroySecrets(secrets: SharedSecrets): void {
  secrets.viewingKey.destroy();
  secrets.nullifierKey.destroy();
}

/** Destroys the shared secrets and every viewing key of `vault`. */
export function destroyVaultSecrets(
  vault: Pick<VaultSecrets, "secrets" | "viewingKeys">,
): void {
  destroySecrets(vault.secrets);
  vault.viewingKeys.forEach((key) => key.destroy());
}
