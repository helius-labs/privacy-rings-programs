/**
 * The sizes a viewing key scheme fixes (design.md, "Key Record"): a tagged
 * public key starts with the scheme's tag byte, and the tag sets the length of
 * the key, of its secret and of every ciphertext of that secret.
 */
import {
  ML_KEM_1024_PUBLIC_KEY_LENGTH,
  ML_KEM_768_PUBLIC_KEY_LENGTH,
  ViewingScheme,
} from "@heliuslabs/spr/keypair";

import { SecretKind } from "./encryption.js";

/** The ML-KEM scheme of every signer's entry key. */
export const SIGNER_KEM_SCHEME = ViewingScheme.MlKem1024;
/** The length of the KEM ciphertext of an entry. */
export const SIGNER_KEM_CIPHERTEXT_LENGTH = 1568;

/** The 31-byte nullifier secret; it always fits the BN254 field. */
export const NULLIFIER_SECRET_LENGTH = 31;

/** The scheme a tag byte opens, or an error for a tag with no known sizes. */
export function viewingSchemeOf(tag: number): ViewingScheme {
  switch (tag) {
    case ViewingScheme.X25519:
    case ViewingScheme.MlKem768:
    case ViewingScheme.MlKem1024:
      return tag;
    default:
      throw new Error(`unsupported viewing key scheme tag ${tag}`);
  }
}

/** The length of a tagged public key of `scheme`. */
export function viewingPublicKeyLength(scheme: ViewingScheme): number {
  switch (scheme) {
    case ViewingScheme.X25519:
      return 33;
    case ViewingScheme.MlKem768:
      return ML_KEM_768_PUBLIC_KEY_LENGTH;
    case ViewingScheme.MlKem1024:
      return ML_KEM_1024_PUBLIC_KEY_LENGTH;
    default:
      throw new Error(`unsupported viewing key scheme ${scheme}`);
  }
}

/** The length of the secret of a viewing key of `scheme`. */
export function viewingSecretLength(scheme: ViewingScheme): number {
  return scheme === ViewingScheme.X25519 ? 32 : 64;
}

/** The kind of secret a viewing key of `scheme` is. */
export function viewingSecretKind(scheme: ViewingScheme): SecretKind {
  return scheme === ViewingScheme.X25519
    ? SecretKind.X25519ViewingKey
    : SecretKind.ViewRoot;
}
