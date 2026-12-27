/**
 * The key record (design.md, "Key Record"): the shared viewing secret
 * encrypted to every signer's ML-KEM key, with the nullifier secret and all
 * earlier viewing secrets encrypted under the current shared viewing secret
 * (see `encryption.ts`). Nothing on chain checks a ciphertext; each signer
 * checks its own entry.
 *
 * Every viewing public key is tagged with its scheme, and the tag fixes the
 * lengths that go with it. The shared viewing key is X25519 for now.
 */
import { randomFillSync } from "node:crypto";

import {
  getAddressDecoder,
  getAddressEncoder,
  type Address,
} from "@solana/kit";
import {
  NullifierKey,
  ViewingKey,
  ViewingScheme,
  type Bytes31,
  type Bytes32,
  type MlKemKeypair,
  type MlKemPublicKey,
} from "@heliuslabs/spr/keypair";

import { ByteReader, ByteWriter, bytesEqual } from "./bytes.js";
import {
  SALT_LENGTH,
  SecretKind,
  TAG_LENGTH,
  decryptFromSigner,
  decryptUnderSecret,
  encryptToSigner,
  encryptUnderSecret,
  entryContext,
  type EncryptionPlace,
} from "./encryption.js";
import {
  NULLIFIER_SECRET_LENGTH,
  SIGNER_KEM_CIPHERTEXT_LENGTH,
  SIGNER_KEM_SCHEME,
  viewingPublicKeyLength,
  viewingSchemeOf,
  viewingSecretKind,
  viewingSecretLength,
} from "./viewingScheme.js";

const addressEncoder = getAddressEncoder();
const addressDecoder = getAddressDecoder();

/** The nullifier secret's salt, ciphertext and tag. */
export const NULLIFIER_CIPHERTEXT_LENGTH =
  SALT_LENGTH + NULLIFIER_SECRET_LENGTH + TAG_LENGTH;

export interface KeyEntry {
  /** The signer's Solana public key: a Squads signer. */
  readonly signer: Address;
  /** The signer's tagged ML-KEM-1024 public key. */
  readonly kemPublicKey: Uint8Array;
  /** The KEM ciphertext of the encapsulation to `kemPublicKey`. */
  readonly kemCiphertext: Uint8Array;
  /** The shared viewing secret encrypted under the encapsulated key, with its tag. */
  readonly ciphertext: Uint8Array;
}

export interface EncryptedViewingKey {
  /** The old secret's tagged public key, checked after decryption. */
  readonly viewingPublicKey: Uint8Array;
  /** The old viewing secret under the shared viewing secret: salt, ciphertext and tag. */
  readonly ciphertext: Uint8Array;
}

export interface KeyRecord {
  /** The wallet account this record belongs to: the Squads Settings. */
  readonly accountId: Address;
  /** 0 at create, incremented by every rotate. */
  readonly epoch: bigint;
  /** The tagged public key of the shared viewing secret. */
  readonly sharedViewingPublicKey: Uint8Array;
  /** Poseidon(nullifier secret); rotate keeps it unchanged. */
  readonly nullifierPublicKey: Bytes32;
  /** The nullifier secret under the shared viewing secret. */
  readonly nullifierCiphertext: Uint8Array;
  /** One entry per wallet signer, sorted by signer. */
  readonly entries: readonly KeyEntry[];
  /** Every previous epoch's viewing key, encrypted, oldest first. */
  readonly oldViewingKeys: readonly EncryptedViewingKey[];
}

/** A signer as the key record needs it: its key and ML-KEM public key. */
export interface KeyRecipient {
  readonly key: Address;
  readonly kemPublicKey: MlKemPublicKey;
}

/** The vault's two shared secrets, recovered from or written to a record. */
export interface SharedSecrets {
  readonly viewingKey: ViewingKey;
  readonly nullifierKey: NullifierKey;
}

/** The scheme of a tagged public key. */
function schemeOfTagged(publicKey: Uint8Array): ViewingScheme {
  const [tag] = publicKey;
  if (tag === undefined) throw new Error("a tagged public key is empty");
  return viewingSchemeOf(tag);
}

function checkTagged(publicKey: Uint8Array, field: string): ViewingScheme {
  const scheme = schemeOfTagged(publicKey);
  if (publicKey.length !== viewingPublicKeyLength(scheme)) {
    throw new Error(`${field} does not have the length of its scheme`);
  }
  return scheme;
}

function checkLengths(record: KeyRecord): void {
  checkHistoryLength(record);
  const viewingScheme = checkTagged(
    record.sharedViewingPublicKey,
    "shared viewing public key",
  );
  if (record.nullifierCiphertext.length !== NULLIFIER_CIPHERTEXT_LENGTH) {
    throw new Error("nullifier ciphertext has the wrong length");
  }
  const entryCiphertextLength = viewingSecretLength(viewingScheme) + TAG_LENGTH;
  for (const entry of record.entries) {
    if (
      checkTagged(entry.kemPublicKey, "entry KEM public key") !==
        SIGNER_KEM_SCHEME ||
      entry.kemCiphertext.length !== SIGNER_KEM_CIPHERTEXT_LENGTH ||
      entry.ciphertext.length !== entryCiphertextLength
    ) {
      throw new Error(`the entry of ${entry.signer} has the wrong lengths`);
    }
  }
  for (const oldKey of record.oldViewingKeys) {
    const scheme = checkTagged(
      oldKey.viewingPublicKey,
      "old viewing public key",
    );
    if (
      oldKey.ciphertext.length !==
      SALT_LENGTH + viewingSecretLength(scheme) + TAG_LENGTH
    ) {
      throw new Error("an old viewing key ciphertext has the wrong length");
    }
  }
}

export function encodeKeyRecord(record: KeyRecord): Uint8Array {
  checkLengths(record);
  const writer = new ByteWriter()
    .bytes(addressEncoder.encode(record.accountId))
    .u64(record.epoch)
    .bytes(record.sharedViewingPublicKey)
    .bytes(record.nullifierPublicKey)
    .bytes(record.nullifierCiphertext)
    .u32(record.entries.length);
  for (const entry of record.entries) {
    writer
      .bytes(addressEncoder.encode(entry.signer))
      .bytes(entry.kemPublicKey)
      .bytes(entry.kemCiphertext)
      .bytes(entry.ciphertext);
  }
  writer.u32(record.oldViewingKeys.length);
  for (const oldKey of record.oldViewingKeys) {
    writer.bytes(oldKey.viewingPublicKey).bytes(oldKey.ciphertext);
  }
  return writer.finish();
}

/** A tagged public key: its tag byte, then the rest at the scheme's length. */
function readTagged(reader: ByteReader, field: string): Uint8Array {
  const tag = reader.bytes(1, `${field} tag`);
  const scheme = schemeOfTagged(tag);
  const rest = reader.bytes(viewingPublicKeyLength(scheme) - 1, field);
  const out = new Uint8Array(tag.length + rest.length);
  out.set(tag, 0);
  out.set(rest, tag.length);
  return out;
}

export function decodeKeyRecord(data: Uint8Array): KeyRecord {
  const reader = new ByteReader(data, "key record");
  const accountId = addressDecoder.decode(reader.bytes(32, "account id"));
  const epoch = reader.u64("epoch");
  const sharedViewingPublicKey = readTagged(reader, "shared_viewing_pubkey");
  const nullifierPublicKey = reader.bytes(32, "nullifier_pubkey") as Bytes32;
  const nullifierCiphertext = reader.bytes(
    NULLIFIER_CIPHERTEXT_LENGTH,
    "nullifier_ciphertext",
  );
  const entryCiphertextLength =
    viewingSecretLength(schemeOfTagged(sharedViewingPublicKey)) + TAG_LENGTH;
  const count = reader.u32("entries length");
  const entries: KeyEntry[] = [];
  for (let index = 0; index < count; index += 1) {
    entries.push({
      signer: addressDecoder.decode(reader.bytes(32, "entry signer")),
      kemPublicKey: readTagged(reader, "entry kem_pubkey"),
      kemCiphertext: reader.bytes(
        SIGNER_KEM_CIPHERTEXT_LENGTH,
        "entry kem_ciphertext",
      ),
      ciphertext: reader.bytes(entryCiphertextLength, "entry ciphertext"),
    });
  }
  const oldCount = reader.u32("old viewing keys length");
  if (BigInt(oldCount) !== epoch) {
    throw new Error("old viewing key count must match the record epoch");
  }
  const oldViewingKeys: EncryptedViewingKey[] = [];
  for (let index = 0; index < oldCount; index += 1) {
    const viewingPublicKey = readTagged(reader, "old viewing public key");
    oldViewingKeys.push({
      viewingPublicKey,
      ciphertext: reader.bytes(
        SALT_LENGTH +
          viewingSecretLength(schemeOfTagged(viewingPublicKey)) +
          TAG_LENGTH,
        "old viewing secret ciphertext",
      ),
    });
  }
  reader.end();
  const record = {
    accountId,
    epoch,
    sharedViewingPublicKey,
    nullifierPublicKey,
    nullifierCiphertext,
    entries,
    oldViewingKeys,
  };
  checkLengths(record);
  return record;
}

function checkHistoryLength(record: KeyRecord): void {
  if (BigInt(record.oldViewingKeys.length) !== record.epoch) {
    throw new Error("old viewing key count must match the record epoch");
  }
}

/** Verify against the previous published record before approving a rotation. */
export function checkKeyHistory(record: KeyRecord, previous?: KeyRecord): void {
  checkHistoryLength(record);
  if (previous === undefined) {
    if (record.epoch !== 0n)
      throw new Error("rotation approval needs the previous key record");
    return;
  }
  checkHistoryLength(previous);
  if (
    record.accountId !== previous.accountId ||
    record.epoch !== previous.epoch + 1n ||
    !bytesEqual(record.nullifierPublicKey, previous.nullifierPublicKey)
  ) {
    throw new Error("key record does not extend the previous record");
  }
  // A signer kept across the rotation keeps the KEM key of its previous entry,
  // so the rotator cannot choose whom a kept signer's secrets are encrypted to.
  for (const entry of record.entries) {
    const before = previous.entries.find(
      (candidate) => candidate.signer === entry.signer,
    );
    if (
      before !== undefined &&
      !bytesEqual(before.kemPublicKey, entry.kemPublicKey)
    ) {
      throw new Error(
        `the KEM key of kept signer ${entry.signer} differs from its previous entry`,
      );
    }
  }
  const expected = [
    ...previous.oldViewingKeys.map(({ viewingPublicKey }) => viewingPublicKey),
    previous.sharedViewingPublicKey,
  ];
  if (
    !record.oldViewingKeys.every((entry, index) => {
      const publicKey = expected.at(index);
      return (
        publicKey !== undefined && bytesEqual(entry.viewingPublicKey, publicKey)
      );
    })
  ) {
    throw new Error(
      "old viewing keys must preserve the complete previous history",
    );
  }
}

/** The shared viewing key must be X25519 until the registry takes ML-KEM keys. */
function requireX25519(publicKey: Uint8Array, what: string): void {
  if (schemeOfTagged(publicKey) !== ViewingScheme.X25519) {
    throw new Error(
      `${what} is not an X25519 viewing key, which is the only supported scheme`,
    );
  }
}

/** Each previous viewing secret encrypted under `current`, in its own place. */
function encryptOldViewingKeys(
  current: Uint8Array,
  place: EncryptionPlace,
  previous: readonly ViewingKey[],
): EncryptedViewingKey[] {
  return previous.map((key, index) => {
    const secret = key.secretBytes();
    const viewingPublicKey = key.publicKey().toBytes();
    try {
      return {
        viewingPublicKey,
        ciphertext: encryptUnderSecret(
          current,
          {
            ...place,
            kind: viewingSecretKind(schemeOfTagged(viewingPublicKey)),
          },
          index,
          secret,
        ),
      };
    } finally {
      secret.fill(0);
    }
  });
}

/** A fresh random nullifier secret; 31 bytes always fit the BN254 field. */
export function generateNullifierKey(): NullifierKey {
  const secret = randomFillSync(new Uint8Array(NULLIFIER_SECRET_LENGTH));
  try {
    // `fromSecret` keeps its own copy.
    return NullifierKey.fromSecret(secret as Bytes31);
  } finally {
    secret.fill(0);
  }
}

/**
 * Encrypts `secrets` to `recipients`. Create passes epoch 0 and fresh
 * secrets; rotate passes the next epoch, a new viewing key, the recovered
 * nullifier key and all prior viewing keys, oldest first, ending with the
 * previous current key.
 */
export function buildKeyRecord(
  input: Readonly<{
    accountId: Address;
    epoch: bigint;
    secrets: SharedSecrets;
    previousViewingKeys: readonly ViewingKey[];
    recipients: readonly KeyRecipient[];
  }>,
): KeyRecord {
  if (BigInt(input.previousViewingKeys.length) !== input.epoch) {
    throw new Error("one old viewing key is required for every previous epoch");
  }
  const publicKeys = new Set<string>([
    Buffer.from(input.secrets.viewingKey.publicKey().toBytes()).toString("hex"),
  ]);
  for (const key of input.previousViewingKeys) {
    const publicKey = Buffer.from(key.publicKey().toBytes()).toString("hex");
    if (publicKeys.has(publicKey))
      throw new Error("viewing key history contains a duplicate key");
    publicKeys.add(publicKey);
  }
  if (input.recipients.length === 0)
    throw new Error("a key record needs a signer");
  const recipients = [...input.recipients].sort((a, b) =>
    compareAddresses(a.key, b.key),
  );
  const seen = new Set<Address>();
  for (const { key, kemPublicKey } of recipients) {
    if (seen.has(key)) throw new Error(`signer ${key} is listed twice`);
    seen.add(key);
    if (kemPublicKey.scheme() !== SIGNER_KEM_SCHEME) {
      throw new Error(`the KEM key of ${key} is not an ML-KEM-1024 key`);
    }
  }

  const sharedViewingPublicKey = input.secrets.viewingKey.publicKey().toBytes();
  requireX25519(sharedViewingPublicKey, "the shared viewing key");
  const viewingScheme = schemeOfTagged(sharedViewingPublicKey);
  const viewingPlace: EncryptionPlace = {
    accountId: input.accountId,
    epoch: input.epoch,
    kind: viewingSecretKind(viewingScheme),
  };
  const viewingSecret = input.secrets.viewingKey.secretBytes();
  const nullifierSecret = input.secrets.nullifierKey.secretBytes();
  try {
    return {
      accountId: input.accountId,
      epoch: input.epoch,
      sharedViewingPublicKey,
      nullifierPublicKey: input.secrets.nullifierKey.publicKey(),
      nullifierCiphertext: encryptUnderSecret(
        viewingSecret,
        { ...viewingPlace, kind: SecretKind.Nullifier },
        0,
        nullifierSecret,
      ),
      entries: recipients.map((recipient) => ({
        signer: recipient.key,
        kemPublicKey: recipient.kemPublicKey.toBytes(),
        ...encryptToSigner(
          recipient.kemPublicKey,
          entryContext(viewingPlace, recipient.key),
          viewingSecret,
        ),
      })),
      oldViewingKeys: encryptOldViewingKeys(
        viewingSecret,
        viewingPlace,
        input.previousViewingKeys,
      ),
    };
  } finally {
    viewingSecret.fill(0);
    nullifierSecret.fill(0);
  }
}

/** Every current signer can recover the old viewing secrets from this record. */
export function recoverOldViewingKeys(
  record: KeyRecord,
  current: ViewingKey,
): ViewingKey[] {
  checkHistoryLength(record);
  if (
    !bytesEqual(current.publicKey().toBytes(), record.sharedViewingPublicKey)
  ) {
    throw new Error("historical keys require the current shared viewing key");
  }
  const place: EncryptionPlace = {
    accountId: record.accountId,
    epoch: record.epoch,
    kind: viewingSecretKind(schemeOfTagged(record.sharedViewingPublicKey)),
  };
  const currentSecret = current.secretBytes();
  const recovered: ViewingKey[] = [];
  const seen = new Set<string>([
    Buffer.from(record.sharedViewingPublicKey).toString("hex"),
  ]);
  try {
    for (const [index, entry] of record.oldViewingKeys.entries()) {
      requireX25519(entry.viewingPublicKey, "an old viewing key");
      const publicKey = Buffer.from(entry.viewingPublicKey).toString("hex");
      if (seen.has(publicKey))
        throw new Error("viewing key history contains a duplicate key");
      seen.add(publicKey);
      const secret = decryptUnderSecret(
        currentSecret,
        {
          ...place,
          kind: viewingSecretKind(schemeOfTagged(entry.viewingPublicKey)),
        },
        index,
        entry.ciphertext,
      );
      let key;
      try {
        key = ViewingKey.fromBytes(secret as Bytes32);
      } finally {
        secret.fill(0);
      }
      if (!bytesEqual(key.publicKey().toBytes(), entry.viewingPublicKey)) {
        key.destroy();
        throw new Error(
          "the decrypted old viewing secret does not match its public key",
        );
      }
      recovered.push(key);
    }
    return recovered;
  } catch (error) {
    recovered.forEach((key) => key.destroy());
    throw error;
  } finally {
    currentSecret.fill(0);
  }
}

/**
 * Decrypts the signer's entry, then the nullifier secret, and checks both
 * against the record's public keys. A failure means the record holds a bad
 * ciphertext for this signer.
 */
export function recoverSharedSecrets(
  record: KeyRecord,
  signer: Address,
  kem: MlKemKeypair,
): SharedSecrets {
  const entry = record.entries.find((candidate) => candidate.signer === signer);
  if (entry === undefined)
    throw new Error(`${signer} has no entry in the key record`);
  if (!bytesEqual(entry.kemPublicKey, kem.publicKey().toBytes())) {
    throw new Error(`the key record entry of ${signer} is for another KEM key`);
  }
  requireX25519(record.sharedViewingPublicKey, "the shared viewing key");
  const place: EncryptionPlace = {
    accountId: record.accountId,
    epoch: record.epoch,
    kind: SecretKind.X25519ViewingKey,
  };
  const viewingSecret = decryptFromSigner(kem, entryContext(place, signer), {
    kemCiphertext: entry.kemCiphertext,
    ciphertext: entry.ciphertext,
  });
  // `fromBytes` and `fromSecret` keep their own copies, so the decrypted
  // plaintexts can be zeroed right away.
  let viewingKey: ViewingKey | undefined;
  try {
    viewingKey = ViewingKey.fromBytes(viewingSecret as Bytes32);
    if (
      !bytesEqual(
        viewingKey.publicKey().toBytes(),
        record.sharedViewingPublicKey,
      )
    ) {
      throw new Error(
        "the decrypted shared viewing secret does not match the key record",
      );
    }
    const nullifierSecret = decryptUnderSecret(
      viewingSecret,
      { ...place, kind: SecretKind.Nullifier },
      0,
      record.nullifierCiphertext,
    );
    const nullifierKey = NullifierKey.fromSecret(nullifierSecret as Bytes31);
    nullifierSecret.fill(0);
    if (!bytesEqual(nullifierKey.publicKey(), record.nullifierPublicKey)) {
      nullifierKey.destroy();
      throw new Error(
        "the decrypted nullifier secret does not match the key record",
      );
    }
    return { viewingKey, nullifierKey };
  } catch (error) {
    viewingKey?.destroy();
    throw error;
  } finally {
    viewingSecret.fill(0);
  }
}

/**
 * The on-chain state a key record must match to be current: the wallet's
 * signer set and the vault's registered viewing key.
 */
export interface OnChainKeyState {
  readonly accountId: Address;
  readonly signers: readonly Address[];
  readonly registeredViewingPublicKey: Uint8Array;
}

export function isCurrentKeyRecord(
  record: KeyRecord,
  state: OnChainKeyState,
): boolean {
  if (record.accountId !== state.accountId) return false;
  const recordSigners = record.entries
    .map((entry) => entry.signer)
    .sort(compareAddresses);
  const signers = [...state.signers].sort(compareAddresses);
  return (
    recordSigners.length === signers.length &&
    recordSigners.every((signer, index) => signer === signers[index]) &&
    bytesEqual(record.sharedViewingPublicKey, state.registeredViewingPublicKey)
  );
}

/** Byte order of the 32-byte keys, the order Squads sorts signers in. */
export function compareAddresses(a: Address, b: Address): number {
  const left = addressEncoder.encode(a);
  const right = addressEncoder.encode(b);
  for (let index = 0; index < left.length; index += 1) {
    const difference = (left[index] ?? 0) - (right[index] ?? 0);
    if (difference !== 0) return difference;
  }
  return 0;
}
