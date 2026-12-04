// Key record wire format, its strict decoder, and the refusal type every
// check throws. Base module, it imports no sibling, and one file owns the
// byte layout.
import { X25519Keypair, X25519PublicKey, poseidon } from "@heliuslabs/spr/keypair";
import {
  type Address,
  type ReadonlyUint8Array,
  fixCodecSize,
  getAddressCodec,
  getArrayCodec,
  getBytesCodec,
  getStructCodec,
  getU16Codec,
  getU8Codec,
  tapCodec,
} from "@solana/kit";

/** Entry slots of the proof circuit, the largest entry count of a record. */
export const MAX_HOLDERS = 17;

/** One code for each refusal of a client check. */
export type RefusalCode =
  | "MalformedKeyRecord"
  | "VaultMismatch"
  | "UploadNotFrozen"
  | "HolderSetMismatch"
  | "ViewingKeyMismatch"
  | "RegistryMismatch"
  | "HistoryMismatch"
  | "ProposalMismatch"
  | "WalletMismatch"
  | "StaleEpoch"
  | "InvalidViewingKey"
  | "NoEntry"
  | "SecretMismatch"
  | "RecordClosed"
  | "InvalidRecordAccount";

/** A failed check. Callers branch on `code`. */
export class Refusal extends Error {
  override readonly name = "Refusal";
  constructor(readonly code: RefusalCode) {
    super(code);
  }
}

export function refuseUnless(condition: boolean, code: RefusalCode): asserts condition {
  if (!condition) throw new Refusal(code);
}

/**
 * Wallet behind a vault, fixed at the create. The program checks the signers
 * of a Squads wallet at each publication, `none` has no member check.
 */
export type Wallet =
  | Readonly<{ kind: "none" }>
  | Readonly<{ kind: "squadsSmartAccount" | "squadsV4"; settings: Address }>;
/** A live record account, the key record and the wallet ahead of it. */
export type Stored = Readonly<{ record: KeyRecord; wallet: Wallet }>;

export type Entry = Readonly<ReturnType<typeof entryCodec.decode>>;
export type OldKey = Readonly<ReturnType<typeof oldKeyCodec.decode>>;
/** Decoded record with no wire counts. `oldKeys.length` is the epoch. */
export type KeyRecord = Readonly<
  Omit<ReturnType<typeof headerCodec.decode>, keyof Counts> & {
    entries: readonly Entry[];
    oldKeys: readonly OldKey[];
  }
>;
type Counts = Record<"entryCount" | "epoch", number>;

export const addressCodec = getAddressCodec();
/** `fixCodecSize` pads a short value and cuts a long one on encode. */
const fixedBytes = (size: number) =>
  tapCodec(fixCodecSize(getBytesCodec(), size), (value) => {
    if (value.length !== size) throw new RangeError("field length");
  });

/** The fixed 164 bytes. Its two counts size the arrays after it. */
const headerCodec = getStructCodec([
  ["vault", addressCodec],
  ["sharedViewingPubkey", fixedBytes(33)],
  ["ephemeralPubkey", fixedBytes(33)],
  ["nullifierPubkey", fixedBytes(32)],
  ["nullifierCiphertext", fixedBytes(31)],
  ["entryCount", getU8Codec()],
  ["epoch", getU16Codec()],
]);
const entryCodec = getStructCodec([
  ["holder", addressCodec],
  ["viewingPubkey", fixedBytes(33)],
  ["ciphertext", fixedBytes(32)],
]);
const oldKeyCodec = getStructCodec([
  ["viewingPubkey", fixedBytes(33)],
  ["ephemeralPubkey", fixedBytes(33)],
  ["ciphertext", fixedBytes(32)],
]);
/** Entries, then old keys with the oldest first. */
const bodyCodec = ({ entryCount, epoch }: Counts) =>
  getStructCodec([
    ["entries", getArrayCodec(entryCodec, { size: entryCount })],
    ["oldKeys", getArrayCodec(oldKeyCodec, { size: epoch })],
  ]);

/** Takes the counts from the array lengths. Runs no decoder check. */
export function encodeKeyRecord({ entries, oldKeys, ...header }: KeyRecord): Uint8Array {
  const counts = { entryCount: entries.length, epoch: oldKeys.length };
  const body = bodyCodec(counts);
  const bytes = new Uint8Array(headerCodec.fixedSize + body.fixedSize);
  headerCodec.write({ ...header, ...counts }, bytes, 0);
  body.write({ entries: [...entries], oldKeys: [...oldKeys] }, bytes, headerCodec.fixedSize);
  return bytes;
}

/** Strict decode. Refuses a wrong length, count, holder order or key. */
export function decodeKeyRecord(data: ReadonlyUint8Array): KeyRecord {
  // 1. Read the fixed header. Its counts fix the one valid total length.
  refuseUnless(data.length >= headerCodec.fixedSize, "MalformedKeyRecord");
  const { entryCount, epoch, ...header } = headerCodec.decode(data);
  // 2. Exact length, and an entry count in `1..=MAX_HOLDERS`.
  const body = bodyCodec({ entryCount, epoch });
  const sized = data.length === headerCodec.fixedSize + body.fixedSize;
  refuseUnless(sized && entryCount >= 1 && entryCount <= MAX_HOLDERS, "MalformedKeyRecord");
  // 3. Holders ascend strictly. No duplicate, and one order per holder set.
  const { entries, oldKeys } = body.decode(data, headerCodec.fixedSize);
  const ascending = entries.every(
    (entry, index) => index === 0 || compareHolders(entries[index - 1]!.holder, entry.holder) < 0,
  );
  refuseUnless(ascending, "MalformedKeyRecord");
  // 4. Each public key is in the encoding and not of low order.
  //    A refusal of `publicKey` reads as `MalformedKeyRecord` here.
  const keys = [
    header.sharedViewingPubkey,
    header.ephemeralPubkey,
    ...entries.map((entry) => entry.viewingPubkey),
    ...oldKeys.flatMap((oldKey) => [oldKey.viewingPubkey, oldKey.ephemeralPubkey]),
  ];
  try {
    keys.forEach(publicKey);
    // 5. Poseidon throws on a nullifier key outside the field.
    poseidon([Uint8Array.from(header.nullifierPubkey)]);
  } catch {
    throw new Refusal("MalformedKeyRecord");
  }
  return { ...header, entries, oldKeys };
}

/** Public scalar. X25519 maps a low-order key to zero under every scalar. */
const LOW_ORDER_PROBE = X25519Keypair.fromBytes(new Uint8Array(32).fill(1));

/** Refuses a key outside the encoding or of low order, where `ecdh` throws. */
export function publicKey(encoded: ReadonlyUint8Array): X25519PublicKey {
  try {
    const key = X25519PublicKey.fromBytes(Uint8Array.from(encoded));
    LOW_ORDER_PROBE.ecdh(key).fill(0);
    return key;
  } catch {
    throw new Refusal("InvalidViewingKey");
  }
}

/** Entry order of a record, lexicographic over the 32 address bytes. */
export function compareHolders(left: Address, right: Address): number {
  const [leftBytes, rightBytes] = [addressCodec.encode(left), addressCodec.encode(right)];
  const index = leftBytes.findIndex((byte, at) => byte !== rightBytes[at]);
  return index < 0 ? 0 : leftBytes[index]! - rightBytes[index]!;
}
