/**
 * Encryption of key record secrets (design.md, "Encryption"). Two shapes:
 *
 * - To a signer: the key comes from a context-bound ML-KEM-1024 encapsulation
 *   to the signer's key. Every encapsulation is fresh, so the key encrypts one
 *   plaintext and the all-zero GCM nonce never repeats under it.
 * - Under the shared viewing secret: the key and nonce come from HKDF-SHA3-512
 *   over that secret, with a random salt stored beside the ciphertext, so
 *   encrypting a different secret at the same position never reuses a nonce.
 *
 * Both bind the record's account, its epoch and the kind of secret into the
 * key. AES-256-GCM authenticates the ciphertext, but anyone can encrypt to a
 * signer's public key, so a successful decryption does not show who wrote the
 * entry. The caller checks every decrypted secret against the record's public
 * keys.
 */
import {
  createCipheriv,
  createDecipheriv,
  hkdfSync,
  randomFillSync,
} from "node:crypto";

import { getAddressEncoder, type Address } from "@solana/kit";
import type { MlKemKeypair, MlKemPublicKey } from "@heliuslabs/spr/keypair";

const addressEncoder = getAddressEncoder();
const utf8Encoder = new TextEncoder();

/** The AES-256-GCM authentication tag appended to every ciphertext. */
export const AES_GCM_TAG_LENGTH = 16;
/** The random salt stored with every ciphertext under the shared secret. */
export const HKDF_SALT_LENGTH = 16;

/** Which secret an encryption carries, so one kind cannot decrypt as another. */
export const SecretKind = Object.freeze({
  Nullifier: 0,
  X25519ViewingKey: 1,
  ViewRoot: 2,
} as const);
export type SecretKind = (typeof SecretKind)[keyof typeof SecretKind];

const ENTRY_CONTEXT_LABEL = utf8Encoder.encode(
  "shared-key-storage/key-record/entry/v1",
);
const SECRET_KDF_LABEL = utf8Encoder.encode(
  "shared-key-storage/key-record/secret/v1",
);

/** Where a ciphertext sits: the account, the epoch and the kind of secret. */
export interface EncryptionScope {
  readonly accountId: Address;
  readonly epoch: bigint;
  readonly kind: SecretKind;
}

function encodeBigEndian(value: bigint, length: number): Uint8Array {
  const encodedBytes = new Uint8Array(length);
  let remaining = value;
  for (let offset = length - 1; offset >= 0; offset -= 1) {
    encodedBytes.set([Number(remaining & 0xffn)], offset);
    remaining >>= 8n;
  }
  if (remaining !== 0n) throw new RangeError("value does not fit its field");
  return encodedBytes;
}

function concatBytes(...parts: readonly ArrayLike<number>[]): Uint8Array {
  const combinedBytes = new Uint8Array(
    parts.reduce((sum, part) => sum + part.length, 0),
  );
  let offset = 0;
  for (const part of parts) {
    combinedBytes.set(part, offset);
    offset += part.length;
  }
  return combinedBytes;
}

/** An application label first, then fixed-length fields, so nothing is ambiguous. */
function encodeLabelledFields(
  label: Uint8Array,
  ...fields: readonly ArrayLike<number>[]
) {
  return concatBytes(Uint8Array.of(label.length), label, ...fields);
}

function encodeEncryptionScope(scope: EncryptionScope): Uint8Array {
  return concatBytes(
    addressEncoder.encode(scope.accountId),
    encodeBigEndian(scope.epoch, 8),
  );
}

/** The encapsulation context of the entry of `signer` in a record. */
export function encodeEntryContext(
  scope: EncryptionScope,
  signer: Address,
): Uint8Array {
  return encodeLabelledFields(
    ENTRY_CONTEXT_LABEL,
    encodeEncryptionScope(scope),
    addressEncoder.encode(signer),
    Uint8Array.of(scope.kind),
  );
}

function aes256GcmEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  const cipher = createCipheriv("aes-256-gcm", key, nonce, {
    authTagLength: AES_GCM_TAG_LENGTH,
  });
  return concatBytes(
    cipher.update(plaintext),
    cipher.final(),
    cipher.getAuthTag(),
  );
}

function aes256GcmDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertextWithTag: Uint8Array,
): Uint8Array {
  if (ciphertextWithTag.length < AES_GCM_TAG_LENGTH) {
    throw new Error("ciphertext is shorter than its authentication tag");
  }
  const tagStart = ciphertextWithTag.length - AES_GCM_TAG_LENGTH;
  const decipher = createDecipheriv("aes-256-gcm", key, nonce, {
    authTagLength: AES_GCM_TAG_LENGTH,
  });
  decipher.setAuthTag(ciphertextWithTag.subarray(tagStart));
  try {
    return concatBytes(
      decipher.update(ciphertextWithTag.subarray(0, tagStart)),
      decipher.final(),
    );
  } catch {
    throw new Error("the ciphertext does not authenticate");
  }
}

const ZERO_NONCE = new Uint8Array(12);

/** An entry encrypted to a signer: the KEM ciphertext and the encrypted secret. */
export interface EntryCiphertext {
  readonly kemCiphertext: Uint8Array;
  /** The secret's encryption followed by its 16-byte tag. */
  readonly ciphertext: Uint8Array;
}

/** Encrypts `plaintext` to the signer's ML-KEM key; `context` binds the entry. */
export function encryptToSigner(
  recipientKemPublicKey: MlKemPublicKey,
  context: Uint8Array,
  plaintext: Uint8Array,
): EntryCiphertext {
  const { kemCiphertext, key: encryptionKey } =
    recipientKemPublicKey.encapsulate(context);
  try {
    return {
      kemCiphertext,
      ciphertext: aes256GcmEncrypt(encryptionKey, ZERO_NONCE, plaintext),
    };
  } finally {
    encryptionKey.fill(0);
  }
}

/** Decrypts an entry with the signer's own keypair; throws if it fails to authenticate. */
export function decryptFromSigner(
  kemKeypair: MlKemKeypair,
  context: Uint8Array,
  entryCiphertext: EntryCiphertext,
): Uint8Array {
  const encryptionKey = kemKeypair.decapsulate(
    entryCiphertext.kemCiphertext,
    context,
  );
  try {
    return aes256GcmDecrypt(
      encryptionKey,
      ZERO_NONCE,
      entryCiphertext.ciphertext,
    );
  } finally {
    encryptionKey.fill(0);
  }
}

function deriveSecretKeyAndNonce(
  sharedSecret: Uint8Array,
  salt: Uint8Array,
  scope: EncryptionScope,
  index: number,
): { encryptionKey: Uint8Array; nonce: Uint8Array } {
  const hkdfInfo = encodeLabelledFields(
    SECRET_KDF_LABEL,
    encodeEncryptionScope(scope),
    Uint8Array.of(scope.kind),
    encodeBigEndian(BigInt(index), 4),
  );
  const derivedKeyMaterial = new Uint8Array(
    hkdfSync("sha3-512", sharedSecret, salt, hkdfInfo, 44),
  );
  const encryptionKey = derivedKeyMaterial.slice(0, 32);
  const nonce = derivedKeyMaterial.slice(32);
  derivedKeyMaterial.fill(0);
  return { encryptionKey, nonce };
}

/**
 * Encrypts `plaintext` under the shared viewing `sharedSecret`: the random salt
 * followed by the ciphertext and tag. `index` is 0 for the nullifier secret and
 * the position in the old key list for an old viewing secret.
 */
export function encryptUnderSharedSecret(
  sharedSecret: Uint8Array,
  scope: EncryptionScope,
  index: number,
  plaintext: Uint8Array,
): Uint8Array {
  const salt = randomFillSync(new Uint8Array(HKDF_SALT_LENGTH));
  const { encryptionKey, nonce } = deriveSecretKeyAndNonce(
    sharedSecret,
    salt,
    scope,
    index,
  );
  try {
    return concatBytes(salt, aes256GcmEncrypt(encryptionKey, nonce, plaintext));
  } finally {
    encryptionKey.fill(0);
  }
}

/** Decrypts what `encryptUnderSharedSecret` wrote; throws if it fails to authenticate. */
export function decryptUnderSharedSecret(
  sharedSecret: Uint8Array,
  scope: EncryptionScope,
  index: number,
  ciphertextWithSalt: Uint8Array,
): Uint8Array {
  if (ciphertextWithSalt.length < HKDF_SALT_LENGTH + AES_GCM_TAG_LENGTH) {
    throw new Error("ciphertext is shorter than its salt and tag");
  }
  const { encryptionKey, nonce } = deriveSecretKeyAndNonce(
    sharedSecret,
    ciphertextWithSalt.subarray(0, HKDF_SALT_LENGTH),
    scope,
    index,
  );
  try {
    return aes256GcmDecrypt(
      encryptionKey,
      nonce,
      ciphertextWithSalt.subarray(HKDF_SALT_LENGTH),
    );
  } finally {
    encryptionKey.fill(0);
  }
}
