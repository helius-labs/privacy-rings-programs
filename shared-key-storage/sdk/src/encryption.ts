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
const utf8 = new TextEncoder();

/** The AES-256-GCM authentication tag appended to every ciphertext. */
export const TAG_LENGTH = 16;
/** The random salt stored with every ciphertext under the shared secret. */
export const SALT_LENGTH = 16;

/** Which secret an encryption carries, so one kind cannot open as another. */
export const SecretKind = Object.freeze({
  Nullifier: 0,
  X25519ViewingKey: 1,
  ViewRoot: 2,
} as const);
export type SecretKind = (typeof SecretKind)[keyof typeof SecretKind];

const ENTRY_LABEL = utf8.encode("shared-key-storage/key-record/entry/v1");
const SECRET_LABEL = utf8.encode("shared-key-storage/key-record/secret/v1");

/** Where a ciphertext sits: the account, the epoch and the kind of secret. */
export interface EncryptionPlace {
  readonly accountId: Address;
  readonly epoch: bigint;
  readonly kind: SecretKind;
}

function bigEndian(value: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let rest = value;
  for (let offset = length - 1; offset >= 0; offset -= 1) {
    out.set([Number(rest & 0xffn)], offset);
    rest >>= 8n;
  }
  if (rest !== 0n) throw new RangeError("value does not fit its field");
  return out;
}

function concat(...parts: readonly ArrayLike<number>[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** An application label first, then fixed-length fields, so nothing is ambiguous. */
function labelled(label: Uint8Array, ...fields: readonly ArrayLike<number>[]) {
  return concat(Uint8Array.of(label.length), label, ...fields);
}

function placeFields(place: EncryptionPlace): Uint8Array {
  return concat(
    addressEncoder.encode(place.accountId),
    bigEndian(place.epoch, 8),
  );
}

/** The encapsulation context of the entry of `signer` in a record. */
export function entryContext(
  place: EncryptionPlace,
  signer: Address,
): Uint8Array {
  return labelled(
    ENTRY_LABEL,
    placeFields(place),
    addressEncoder.encode(signer),
    Uint8Array.of(place.kind),
  );
}

function gcm(
  key: Uint8Array,
  nonce: Uint8Array,
  input: Uint8Array,
  mode: "encrypt" | "decrypt",
): Uint8Array {
  if (mode === "encrypt") {
    const cipher = createCipheriv("aes-256-gcm", key, nonce, {
      authTagLength: TAG_LENGTH,
    });
    return concat(cipher.update(input), cipher.final(), cipher.getAuthTag());
  }
  if (input.length < TAG_LENGTH) {
    throw new Error("ciphertext is shorter than its authentication tag");
  }
  const body = input.subarray(0, input.length - TAG_LENGTH);
  const decipher = createDecipheriv("aes-256-gcm", key, nonce, {
    authTagLength: TAG_LENGTH,
  });
  decipher.setAuthTag(input.subarray(input.length - TAG_LENGTH));
  try {
    return concat(decipher.update(body), decipher.final());
  } catch {
    throw new Error("the ciphertext does not authenticate");
  }
}

const ZERO_NONCE = new Uint8Array(12);

/** An entry encrypted to a signer: the KEM ciphertext and the sealed secret. */
export interface EntryCiphertext {
  readonly kemCiphertext: Uint8Array;
  /** The secret's encryption followed by its 16-byte tag. */
  readonly ciphertext: Uint8Array;
}

/** Encrypts `plaintext` to the signer's ML-KEM key; `context` binds the entry. */
export function encryptToSigner(
  recipient: MlKemPublicKey,
  context: Uint8Array,
  plaintext: Uint8Array,
): EntryCiphertext {
  const { kemCiphertext, key } = recipient.encapsulate(context);
  try {
    return {
      kemCiphertext,
      ciphertext: gcm(key, ZERO_NONCE, plaintext, "encrypt"),
    };
  } finally {
    key.fill(0);
  }
}

/** Opens an entry with the signer's own keypair; throws if it fails to authenticate. */
export function decryptFromSigner(
  keypair: MlKemKeypair,
  context: Uint8Array,
  entry: EntryCiphertext,
): Uint8Array {
  const key = keypair.decapsulate(entry.kemCiphertext, context);
  try {
    return gcm(key, ZERO_NONCE, entry.ciphertext, "decrypt");
  } finally {
    key.fill(0);
  }
}

function secretKey(
  secret: Uint8Array,
  salt: Uint8Array,
  place: EncryptionPlace,
  index: number,
): { key: Uint8Array; nonce: Uint8Array } {
  const info = labelled(
    SECRET_LABEL,
    placeFields(place),
    Uint8Array.of(place.kind),
    bigEndian(BigInt(index), 4),
  );
  const okm = new Uint8Array(hkdfSync("sha3-512", secret, salt, info, 44));
  const key = okm.slice(0, 32);
  const nonce = okm.slice(32);
  okm.fill(0);
  return { key, nonce };
}

/**
 * Encrypts `plaintext` under the shared viewing `secret`: the random salt
 * followed by the ciphertext and tag. `index` is 0 for the nullifier secret and
 * the position in the old key list for an old viewing secret.
 */
export function encryptUnderSecret(
  secret: Uint8Array,
  place: EncryptionPlace,
  index: number,
  plaintext: Uint8Array,
): Uint8Array {
  const salt = randomFillSync(new Uint8Array(SALT_LENGTH));
  const { key, nonce } = secretKey(secret, salt, place, index);
  try {
    return concat(salt, gcm(key, nonce, plaintext, "encrypt"));
  } finally {
    key.fill(0);
  }
}

/** Opens what `encryptUnderSecret` wrote; throws if it fails to authenticate. */
export function decryptUnderSecret(
  secret: Uint8Array,
  place: EncryptionPlace,
  index: number,
  sealed: Uint8Array,
): Uint8Array {
  if (sealed.length < SALT_LENGTH + TAG_LENGTH) {
    throw new Error("ciphertext is shorter than its salt and tag");
  }
  const { key, nonce } = secretKey(
    secret,
    sealed.subarray(0, SALT_LENGTH),
    place,
    index,
  );
  try {
    return gcm(key, nonce, sealed.subarray(SALT_LENGTH), "decrypt");
  } finally {
    key.fill(0);
  }
}
