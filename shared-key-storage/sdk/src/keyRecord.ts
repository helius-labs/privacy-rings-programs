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
  AES_GCM_TAG_LENGTH,
  HKDF_SALT_LENGTH,
  SecretKind,
  decryptFromSigner,
  decryptUnderSharedSecret,
  encodeEntryContext,
  encryptToSigner,
  encryptUnderSharedSecret,
  type EncryptionScope,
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
  HKDF_SALT_LENGTH + NULLIFIER_SECRET_LENGTH + AES_GCM_TAG_LENGTH;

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

/** A signer as the key record needs it: its signer address and ML-KEM public key. */
export interface KeyRecipient {
  readonly signer: Address;
  readonly kemPublicKey: MlKemPublicKey;
}

/** The vault's two shared secrets, recovered from or written to a record. */
export interface SharedSecrets {
  readonly viewingKey: ViewingKey;
  readonly nullifierKey: NullifierKey;
}

/** The scheme of a tagged public key. */
function schemeOfTaggedPublicKey(publicKey: Uint8Array): ViewingScheme {
  const [schemeTag] = publicKey;
  if (schemeTag === undefined) throw new Error("a tagged public key is empty");
  return viewingSchemeOf(schemeTag);
}

function validateTaggedPublicKey(
  publicKey: Uint8Array,
  fieldName: string,
): ViewingScheme {
  const scheme = schemeOfTaggedPublicKey(publicKey);
  if (publicKey.length !== viewingPublicKeyLength(scheme)) {
    throw new Error(`${fieldName} does not have the length of its scheme`);
  }
  return scheme;
}

function checkKeyRecordLengths(record: KeyRecord): void {
  checkViewingKeyHistoryLength(record);
  const viewingScheme = validateTaggedPublicKey(
    record.sharedViewingPublicKey,
    "shared viewing public key",
  );
  if (record.nullifierCiphertext.length !== NULLIFIER_CIPHERTEXT_LENGTH) {
    throw new Error("nullifier ciphertext has the wrong length");
  }
  const entryCiphertextLength =
    viewingSecretLength(viewingScheme) + AES_GCM_TAG_LENGTH;
  for (const entry of record.entries) {
    if (
      validateTaggedPublicKey(entry.kemPublicKey, "entry KEM public key") !==
        SIGNER_KEM_SCHEME ||
      entry.kemCiphertext.length !== SIGNER_KEM_CIPHERTEXT_LENGTH ||
      entry.ciphertext.length !== entryCiphertextLength
    ) {
      throw new Error(`the entry of ${entry.signer} has the wrong lengths`);
    }
  }
  for (const oldViewingKey of record.oldViewingKeys) {
    const scheme = validateTaggedPublicKey(
      oldViewingKey.viewingPublicKey,
      "old viewing public key",
    );
    if (
      oldViewingKey.ciphertext.length !==
      HKDF_SALT_LENGTH + viewingSecretLength(scheme) + AES_GCM_TAG_LENGTH
    ) {
      throw new Error("an old viewing key ciphertext has the wrong length");
    }
  }
}

export function encodeKeyRecord(record: KeyRecord): Uint8Array {
  checkKeyRecordLengths(record);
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
  for (const oldViewingKey of record.oldViewingKeys) {
    writer
      .bytes(oldViewingKey.viewingPublicKey)
      .bytes(oldViewingKey.ciphertext);
  }
  return writer.finish();
}

/** A tagged public key: its tag byte, then the rest at the scheme's length. */
function readTaggedPublicKey(
  reader: ByteReader,
  fieldName: string,
): Uint8Array {
  const schemeTag = reader.u8(`${fieldName} tag`);
  const scheme = viewingSchemeOf(schemeTag);
  const keyBytes = reader.bytes(viewingPublicKeyLength(scheme) - 1, fieldName);
  return new ByteWriter().u8(schemeTag).bytes(keyBytes).finish();
}

export function decodeKeyRecord(bytes: Uint8Array): KeyRecord {
  const reader = new ByteReader(bytes, "key record");
  const accountId = addressDecoder.decode(reader.bytes(32, "account id"));
  const epoch = reader.u64("epoch");
  const sharedViewingPublicKey = readTaggedPublicKey(
    reader,
    "shared_viewing_pubkey",
  );
  const nullifierPublicKey = reader.bytes(32, "nullifier_pubkey") as Bytes32;
  const nullifierCiphertext = reader.bytes(
    NULLIFIER_CIPHERTEXT_LENGTH,
    "nullifier_ciphertext",
  );
  const entryCiphertextLength =
    viewingSecretLength(schemeOfTaggedPublicKey(sharedViewingPublicKey)) +
    AES_GCM_TAG_LENGTH;
  const entryCount = reader.u32("entries length");
  const entries: KeyEntry[] = [];
  for (let index = 0; index < entryCount; index += 1) {
    entries.push({
      signer: addressDecoder.decode(reader.bytes(32, "entry signer")),
      kemPublicKey: readTaggedPublicKey(reader, "entry kem_pubkey"),
      kemCiphertext: reader.bytes(
        SIGNER_KEM_CIPHERTEXT_LENGTH,
        "entry kem_ciphertext",
      ),
      ciphertext: reader.bytes(entryCiphertextLength, "entry ciphertext"),
    });
  }
  const oldViewingKeyCount = reader.u32("old viewing keys length");
  if (BigInt(oldViewingKeyCount) !== epoch) {
    throw new Error("old viewing key count must match the record epoch");
  }
  const oldViewingKeys: EncryptedViewingKey[] = [];
  for (let index = 0; index < oldViewingKeyCount; index += 1) {
    const viewingPublicKey = readTaggedPublicKey(
      reader,
      "old viewing public key",
    );
    oldViewingKeys.push({
      viewingPublicKey,
      ciphertext: reader.bytes(
        HKDF_SALT_LENGTH +
          viewingSecretLength(schemeOfTaggedPublicKey(viewingPublicKey)) +
          AES_GCM_TAG_LENGTH,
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
  checkKeyRecordLengths(record);
  return record;
}

function checkViewingKeyHistoryLength(record: KeyRecord): void {
  if (BigInt(record.oldViewingKeys.length) !== record.epoch) {
    throw new Error("old viewing key count must match the record epoch");
  }
}

/** Verify against the previous published record before approving a rotation. */
export function checkKeyHistory(
  record: KeyRecord,
  previousRecord?: KeyRecord,
): void {
  checkViewingKeyHistoryLength(record);
  if (previousRecord === undefined) {
    if (record.epoch !== 0n)
      throw new Error("rotation approval needs the previous key record");
    return;
  }
  checkViewingKeyHistoryLength(previousRecord);
  if (
    record.accountId !== previousRecord.accountId ||
    record.epoch !== previousRecord.epoch + 1n ||
    !bytesEqual(record.nullifierPublicKey, previousRecord.nullifierPublicKey)
  ) {
    throw new Error("key record does not extend the previous record");
  }
  // A signer kept across the rotation keeps the KEM key of its previous entry,
  // so the rotator cannot choose whom a kept signer's secrets are encrypted to.
  for (const entry of record.entries) {
    const previousEntry = previousRecord.entries.find(
      (candidate) => candidate.signer === entry.signer,
    );
    if (
      previousEntry !== undefined &&
      !bytesEqual(previousEntry.kemPublicKey, entry.kemPublicKey)
    ) {
      throw new Error(
        `the KEM key of kept signer ${entry.signer} differs from its previous entry`,
      );
    }
  }
  const expectedOldViewingPublicKeys = [
    ...previousRecord.oldViewingKeys.map(
      ({ viewingPublicKey }) => viewingPublicKey,
    ),
    previousRecord.sharedViewingPublicKey,
  ];
  if (
    !record.oldViewingKeys.every((entry, index) => {
      const expectedPublicKey = expectedOldViewingPublicKeys.at(index);
      return (
        expectedPublicKey !== undefined &&
        bytesEqual(entry.viewingPublicKey, expectedPublicKey)
      );
    })
  ) {
    throw new Error(
      "old viewing keys must preserve the complete previous history",
    );
  }
}

/** The shared viewing key must be X25519 until the registry takes ML-KEM keys. */
function requireX25519(publicKey: Uint8Array, fieldName: string): void {
  if (schemeOfTaggedPublicKey(publicKey) !== ViewingScheme.X25519) {
    throw new Error(
      `${fieldName} is not an X25519 viewing key, which is the only supported scheme`,
    );
  }
}

/** Each previous viewing secret encrypted under `currentViewingSecret`, in its own scope. */
function encryptOldViewingKeys(
  currentViewingSecret: Uint8Array,
  scope: EncryptionScope,
  previousViewingKeys: readonly ViewingKey[],
): EncryptedViewingKey[] {
  return previousViewingKeys.map((previousViewingKey, index) => {
    const previousViewingSecret = previousViewingKey.secretBytes();
    const viewingPublicKey = previousViewingKey.publicKey().toBytes();
    try {
      return {
        viewingPublicKey,
        ciphertext: encryptUnderSharedSecret(
          currentViewingSecret,
          {
            ...scope,
            kind: viewingSecretKind(schemeOfTaggedPublicKey(viewingPublicKey)),
          },
          index,
          previousViewingSecret,
        ),
      };
    } finally {
      previousViewingSecret.fill(0);
    }
  });
}

/** A fresh random nullifier secret; 31 bytes always fit the BN254 field. */
export function generateNullifierKey(): NullifierKey {
  const nullifierSecret = randomFillSync(
    new Uint8Array(NULLIFIER_SECRET_LENGTH),
  );
  try {
    // `fromSecret` keeps its own copy.
    return NullifierKey.fromSecret(nullifierSecret as Bytes31);
  } finally {
    nullifierSecret.fill(0);
  }
}

function addUniqueViewingPublicKey(
  seenViewingPublicKeys: Set<string>,
  publicKey: Uint8Array,
): void {
  const viewingPublicKeyHex = Buffer.from(publicKey).toString("hex");
  if (seenViewingPublicKeys.has(viewingPublicKeyHex)) {
    throw new Error("viewing key history contains a duplicate key");
  }
  seenViewingPublicKeys.add(viewingPublicKeyHex);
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
  const sharedViewingPublicKey = input.secrets.viewingKey.publicKey().toBytes();
  const seenViewingPublicKeys = new Set<string>();
  addUniqueViewingPublicKey(seenViewingPublicKeys, sharedViewingPublicKey);
  for (const previousViewingKey of input.previousViewingKeys) {
    addUniqueViewingPublicKey(
      seenViewingPublicKeys,
      previousViewingKey.publicKey().toBytes(),
    );
  }
  if (input.recipients.length === 0)
    throw new Error("a key record needs a signer");
  const sortedRecipients = [...input.recipients].sort((left, right) =>
    compareAddresses(left.signer, right.signer),
  );
  const seenSigners = new Set<Address>();
  for (const { signer, kemPublicKey } of sortedRecipients) {
    if (seenSigners.has(signer))
      throw new Error(`signer ${signer} is listed twice`);
    seenSigners.add(signer);
    if (kemPublicKey.scheme() !== SIGNER_KEM_SCHEME) {
      throw new Error(`the KEM key of ${signer} is not an ML-KEM-1024 key`);
    }
  }

  requireX25519(sharedViewingPublicKey, "the shared viewing key");
  const viewingScheme = schemeOfTaggedPublicKey(sharedViewingPublicKey);
  const viewingScope: EncryptionScope = {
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
      nullifierCiphertext: encryptUnderSharedSecret(
        viewingSecret,
        { ...viewingScope, kind: SecretKind.Nullifier },
        0,
        nullifierSecret,
      ),
      entries: sortedRecipients.map((recipient) => ({
        signer: recipient.signer,
        kemPublicKey: recipient.kemPublicKey.toBytes(),
        ...encryptToSigner(
          recipient.kemPublicKey,
          encodeEntryContext(viewingScope, recipient.signer),
          viewingSecret,
        ),
      })),
      oldViewingKeys: encryptOldViewingKeys(
        viewingSecret,
        viewingScope,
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
  currentViewingKey: ViewingKey,
): ViewingKey[] {
  checkViewingKeyHistoryLength(record);
  if (
    !bytesEqual(
      currentViewingKey.publicKey().toBytes(),
      record.sharedViewingPublicKey,
    )
  ) {
    throw new Error("historical keys require the current shared viewing key");
  }
  const scope: EncryptionScope = {
    accountId: record.accountId,
    epoch: record.epoch,
    kind: viewingSecretKind(
      schemeOfTaggedPublicKey(record.sharedViewingPublicKey),
    ),
  };
  const currentViewingSecret = currentViewingKey.secretBytes();
  const recoveredViewingKeys: ViewingKey[] = [];
  const seenViewingPublicKeys = new Set<string>();
  addUniqueViewingPublicKey(
    seenViewingPublicKeys,
    record.sharedViewingPublicKey,
  );
  try {
    for (const [
      index,
      encryptedViewingKey,
    ] of record.oldViewingKeys.entries()) {
      requireX25519(encryptedViewingKey.viewingPublicKey, "an old viewing key");
      addUniqueViewingPublicKey(
        seenViewingPublicKeys,
        encryptedViewingKey.viewingPublicKey,
      );
      const decryptedViewingSecret = decryptUnderSharedSecret(
        currentViewingSecret,
        {
          ...scope,
          kind: viewingSecretKind(
            schemeOfTaggedPublicKey(encryptedViewingKey.viewingPublicKey),
          ),
        },
        index,
        encryptedViewingKey.ciphertext,
      );
      let viewingKey;
      try {
        viewingKey = ViewingKey.fromBytes(decryptedViewingSecret as Bytes32);
      } finally {
        decryptedViewingSecret.fill(0);
      }
      if (
        !bytesEqual(
          viewingKey.publicKey().toBytes(),
          encryptedViewingKey.viewingPublicKey,
        )
      ) {
        viewingKey.destroy();
        throw new Error(
          "the decrypted old viewing secret does not match its public key",
        );
      }
      recoveredViewingKeys.push(viewingKey);
    }
    return recoveredViewingKeys;
  } catch (error) {
    recoveredViewingKeys.forEach((viewingKey) => viewingKey.destroy());
    throw error;
  } finally {
    currentViewingSecret.fill(0);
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
  kemKeypair: MlKemKeypair,
): SharedSecrets {
  const entry = record.entries.find((candidate) => candidate.signer === signer);
  if (entry === undefined)
    throw new Error(`${signer} has no entry in the key record`);
  if (!bytesEqual(entry.kemPublicKey, kemKeypair.publicKey().toBytes())) {
    throw new Error(`the key record entry of ${signer} is for another KEM key`);
  }
  requireX25519(record.sharedViewingPublicKey, "the shared viewing key");
  const scope: EncryptionScope = {
    accountId: record.accountId,
    epoch: record.epoch,
    kind: SecretKind.X25519ViewingKey,
  };
  const viewingSecret = decryptFromSigner(
    kemKeypair,
    encodeEntryContext(scope, signer),
    {
      kemCiphertext: entry.kemCiphertext,
      ciphertext: entry.ciphertext,
    },
  );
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
    const nullifierSecret = decryptUnderSharedSecret(
      viewingSecret,
      { ...scope, kind: SecretKind.Nullifier },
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
  const sortedSigners = [...state.signers].sort(compareAddresses);
  return (
    recordSigners.length === sortedSigners.length &&
    recordSigners.every((signer, index) => signer === sortedSigners[index]) &&
    bytesEqual(record.sharedViewingPublicKey, state.registeredViewingPublicKey)
  );
}

/** Byte order of the 32-byte keys, the order Squads sorts signers in. */
export function compareAddresses(left: Address, right: Address): number {
  const leftBytes = addressEncoder.encode(left);
  const rightBytes = addressEncoder.encode(right);
  for (let index = 0; index < leftBytes.length; index += 1) {
    const difference = (leftBytes[index] ?? 0) - (rightBytes[index] ?? 0);
    if (difference !== 0) return difference;
  }
  return 0;
}
