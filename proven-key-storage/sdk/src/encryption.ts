// Encrypts a key record to its holders and opens it again. Raw secret bytes
// live only here and in the `Witness` the caller zeroes.
import {
  type Bytes31,
  type Bytes32,
  NullifierKey,
  ViewingKey,
  X25519Keypair,
  poseidon,
  symmetricApply,
} from "@heliuslabs/spr/keypair";
import {
  type Address,
  type ReadonlyUint8Array,
  bytesEqual,
  getBase16Encoder,
  mergeBytes,
} from "@solana/kit";

import {
  type Entry,
  type KeyRecord,
  type OldKey,
  MAX_HOLDERS,
  Refusal,
  compareHolders,
  publicKey,
  refuseUnless,
} from "./record.js";

const ascii = (text: string) => new TextEncoder().encode(text);
/** Domain tag, first input of the agreement hash. */
const AGREEMENT_TAG = ascii("CT_S");
/**
 * The nullifier and old key ciphertexts share an ephemeral key and a recipient.
 * One label per ciphertext kind keeps the key streams apart.
 */
const entryCipher = cipher("TSPP/sk/vk");
const nullifierCipher = cipher("TSPP/sk/nk");
const oldKeyCipher = cipher("TSPP/sk/ok");
/** No record ciphertext has the label of the review copy. */
const reviewCipher = cipher("TSPP/sk/rv");
const PUBLIC_KEY_LENGTH = 33;
/** `4 * L`, with `L` the order of the Curve25519 subgroup, little-endian. */
const SIGN_BOUND = getBase16Encoder().encode(
  "b44fd773698c49605973de8b7ae77b53".padEnd(62, "0") + "40",
);

/** A holder and its registered viewing public key, the input of one entry. */
export type Holder = Omit<Entry, "ciphertext">;
/**
 * The key operations of one agreement side. A viewing key and an ephemeral
 * keypair both fit.
 */
export type Opener = Pick<ViewingKey, "publicKey" | "ecdh">;
export type HolderKey = Readonly<{ holder: Address; key: Opener }>;

/** `history` holds the earlier shared viewing keys, oldest first. */
export type Secrets = Readonly<{
  viewing: ViewingKey;
  nullifier: NullifierKey;
  history: readonly ViewingKey[];
}>;
/** The current record with its recovered secrets, the input of a rotation. */
export type Opened = Readonly<{ record: KeyRecord; secrets: Secrets }>;

/**
 * Private inputs of the proof as raw secret bytes. The caller zeroes each
 * array after the proof.
 */
export type Witness = Readonly<
  Record<"viewing" | "ephemeral" | "nullifier" | "previous", Uint8Array>
>;

/**
 * One side of an X25519 agreement. `role` fixes the key order of the agreement
 * hash, ephemeral key before recipient key.
 */
type Channel = Readonly<{ own: Opener; role: "ephemeral" | "recipient"; peer: ReadonlyUint8Array }>;

/** Refuses a holder set the record format cannot list. */
export function checkHolderSet(holders: readonly Address[]): void {
  if (holders.length < 1 || holders.length > MAX_HOLDERS) throw new RangeError("holder count");
  if (new Set(holders).size !== holders.length) throw new RangeError("duplicate holder");
}

export function destroySecrets(secrets: Secrets): void {
  [secrets.viewing, secrets.nullifier, ...secrets.history].forEach((key) => key.destroy());
}

/**
 * Builds the record of one epoch under a fresh shared viewing key and a fresh
 * ephemeral key. With `previous` it is a rotation and appends one old key.
 */
export function encryptRecord(input: {
  vault: Address;
  holders: readonly Holder[];
  previous?: Opened | undefined;
  nullifier?: NullifierKey | undefined;
}): { record: KeyRecord; witness: Witness } {
  const { vault, holders, previous } = input;
  checkHolderSet(holders.map(({ holder }) => holder));
  const supplied = previous?.secrets.nullifier ?? input.nullifier;
  let nullifier = supplied;
  let ephemeral: X25519Keypair | undefined;
  const copies: Uint8Array[] = [];
  let viewing = ViewingKey.generate();
  try {
    // 1. Fresh shared viewing key and ephemeral key. No caller supplies either.
    while (!consume(viewing.secretBytes(), aboveSignBound)) {
      viewing.destroy();
      viewing = ViewingKey.generate();
    }
    ephemeral = X25519Keypair.generate();
    // 2. The nullifier secret never rotates. Reuse the given one or draw one.
    nullifier ??= consume(crypto.getRandomValues(new Uint8Array(31)), nullifierKey);
    // 3. Track each raw secret copy, a failure must zero all of them.
    const copy = (key: { secretBytes(): Uint8Array }) => {
      copies.push(key.secretBytes());
      return copies.at(-1)!;
    };
    // 4. Witness for the prover. At a create `previous` repeats the new secret.
    const witness = {
      viewing: copy(viewing),
      ephemeral: copy(ephemeral),
      nullifier: copy(nullifier),
      previous: copy(previous?.secrets.viewing ?? viewing),
    };
    // 5. Encrypt the new secret to each holder, then sort to the record order.
    //    A holder key the cipher cannot use refuses with `InvalidViewingKey`.
    const sharedViewingPubkey = viewing.publicKey().toBytes();
    const ephemeralPubkey = ephemeral.publicKey().toBytes();
    const encrypting = { own: ephemeral, role: "ephemeral" } as const;
    const toShared = { ...encrypting, peer: sharedViewingPubkey };
    const entries = holders
      .map(({ holder, viewingPubkey }) => {
        const ciphertext = entryCipher({ ...encrypting, peer: viewingPubkey }, witness.viewing);
        return { holder, viewingPubkey, ciphertext };
      })
      .sort((left, right) => compareHolders(left.holder, right.holder));
    // 6. Rotation only. Encrypt the replaced secret to the new shared key.
    const oldKey = previous && {
      viewingPubkey: previous.record.sharedViewingPubkey,
      ephemeralPubkey,
      ciphertext: oldKeyCipher(toShared, witness.previous),
    };
    // 7. Encrypt the nullifier secret to the new shared key. The earlier old
    //    keys stay unchanged, the added one goes last.
    const record = {
      vault,
      sharedViewingPubkey,
      ephemeralPubkey,
      nullifierPubkey: nullifier.publicKey(),
      nullifierCiphertext: nullifierCipher(toShared, witness.nullifier),
      entries,
      oldKeys: oldKey ? [...previous.record.oldKeys, oldKey] : [],
    };
    return { record, witness };
  } catch (error) {
    // 8. A failure returns no witness, zero its copies.
    copies.forEach((secret) => secret.fill(0));
    throw error;
  } finally {
    // 9. Destroy the key objects on every path. A supplied nullifier key
    //    stays with its owner.
    viewing.destroy();
    ephemeral?.destroy();
    if (!supplied) nullifier?.destroy();
  }
}

/**
 * Recovers every secret of the record for one holder. Each secret matches
 * its public key, or the call throws and keeps none.
 */
export function decryptRecord(record: KeyRecord, { holder, key }: HolderKey): Secrets {
  // 1. The entry of the holder, or `NoEntry`.
  const entry = record.entries.find((candidate) => candidate.holder === holder);
  if (!entry) throw new Refusal("NoEntry");
  const recovered: ViewingKey[] = [];
  let nullifier: NullifierKey | undefined;
  try {
    // 2. `recover` checks one secret against its public key and zeroes it.
    const recover = (secret: Uint8Array, { viewingPubkey }: Pick<OldKey, "viewingPubkey">) =>
      consume(secret, () => {
        // One canonical secret per public key, clamped and above `SIGN_BOUND`.
        // Tested on the raw bytes, `ViewingKey.fromBytes` clamps silently.
        const unclamped = (secret[0]! & 7) | ((secret[31]! & 192) ^ 64);
        const canonical = unclamped === 0 && aboveSignBound(secret);
        const viewing = ViewingKey.fromBytes(secret as Bytes32);
        // Tracked ahead of the refusal, the catch below destroys it.
        recovered.unshift(viewing);
        const matches = bytesEqual(viewing.publicKey().toBytes(), viewingPubkey);
        refuseUnless(canonical && matches, "SecretMismatch");
        return viewing;
      });
    // 3. The holder key must be the listed key.
    const opening = { role: "recipient", peer: record.ephemeralPubkey } as const;
    refuseUnless(bytesEqual(key.publicKey().toBytes(), entry.viewingPubkey), "SecretMismatch");
    // 4. The entry opens to the newest shared viewing secret.
    const newest = entryCipher({ ...opening, own: key }, entry.ciphertext);
    const viewing = recover(newest, { viewingPubkey: record.sharedViewingPubkey });
    // 5. The nullifier secret opens under it and matches `nullifierPubkey`.
    const secret = nullifierCipher({ ...opening, own: viewing }, record.nullifierCiphertext);
    nullifier = consume(secret, nullifierKey);
    refuseUnless(bytesEqual(nullifier.publicKey(), record.nullifierPubkey), "SecretMismatch");
    // 6. Newest old key first. Each secret opens the old key of the epoch
    //    before it.
    record.oldKeys.reduceRight((own, oldKey) => {
      const channel = { own, role: "recipient", peer: oldKey.ephemeralPubkey } as const;
      return recover(oldKeyCipher(channel, oldKey.ciphertext), oldKey);
    }, viewing);
    // 7. `recovered` is oldest first, and its last key is `viewing`.
    return { viewing, nullifier, history: recovered.slice(0, -1) };
  } catch (error) {
    // 8. Destroy every recovered key before the error leaves. An error of
    //    another kind reads as `SecretMismatch`.
    recovered.forEach((viewing) => viewing.destroy());
    nullifier?.destroy();
    throw error instanceof Refusal ? error : new Refusal("SecretMismatch");
  }
}

/**
 * Review copy of proposed record bytes, `ephemeral public key || ciphertext`.
 * A fresh ephemeral key for each copy, two copies never share a key stream.
 */
export function sealReview(
  bytes: ReadonlyUint8Array,
  sharedViewingPubkey: ReadonlyUint8Array,
): Uint8Array {
  const ephemeral = X25519Keypair.generate();
  try {
    const channel = { own: ephemeral, role: "ephemeral", peer: sharedViewingPubkey } as const;
    return mergeBytes([ephemeral.publicKey().toBytes(), reviewCipher(channel, bytes)]);
  } finally {
    ephemeral.destroy();
  }
}

/**
 * Opens a review copy with the shared viewing key it was sealed to. The copy
 * has no authentication tag, a changed copy opens to other bytes.
 */
export function openReview(copy: ReadonlyUint8Array, viewing: Opener): Uint8Array {
  refuseUnless(copy.length > PUBLIC_KEY_LENGTH, "InvalidRecordAccount");
  const peer = copy.subarray(0, PUBLIC_KEY_LENGTH);
  return reviewCipher({ own: viewing, role: "recipient", peer }, copy.subarray(PUBLIC_KEY_LENGTH));
}

/**
 * The record cipher under one label. It is its own inverse, an open is the
 * same call with `own` as the recipient.
 */
function cipher(label: string) {
  const info = ascii(label);
  return ({ own, role, peer }: Channel, data: ReadonlyUint8Array): Uint8Array => {
    // 1. The agreement hash takes the ephemeral key ahead of the recipient key.
    const ownKey = own.publicKey().toBytes();
    const keys = role === "ephemeral" ? [ownKey, peer] : [peer, ownKey];
    // 2. `publicKey` refuses a low-order peer, so `dh` is never zero.
    const dh = own.ecdh(publicKey(peer));
    const input = Uint8Array.from(data);
    let agreement: Uint8Array | undefined;
    try {
      // 3. Agreement hash, then the key stream of `info` over the input.
      agreement = poseidon([AGREEMENT_TAG, ...[dh, ...keys].flatMap(pair)]);
      return symmetricApply(agreement, info, input);
    } finally {
      // 4. Zero the shared secret, the input copy and the agreement hash.
      [dh, input, agreement].forEach((secret) => secret?.fill(0));
    }
  };
}

/** `secret > SIGN_BOUND`, little-endian, no branch on a secret byte. */
function aboveSignBound(secret: Uint8Array): boolean {
  let [above, equal] = [0, 1];
  for (let index = 31; index >= 0; index--) {
    const [byte, bound] = [secret[index]!, SIGN_BOUND[index]!];
    // Bit 31 of the difference is set only when `byte > bound`.
    above |= equal & ((bound - byte) >>> 31);
    // Equal bytes give zero, and zero less one alone sets bit 31.
    equal &= ((byte ^ bound) - 1) >>> 31;
  }
  return above === 1;
}

/** Two field elements per byte string, the first 31 bytes and the rest. */
const pair = (bytes: ReadonlyUint8Array) => [bytes.subarray(0, 31), bytes.subarray(31)];

/** Zeroes `secret` on every path. */
function consume<Result>(secret: Uint8Array, use: (secret: Uint8Array) => Result): Result {
  try {
    return use(secret);
  } finally {
    secret.fill(0);
  }
}

const nullifierKey = (secret: Uint8Array) => NullifierKey.fromSecret(secret as Bytes31);
