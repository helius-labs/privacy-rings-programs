/**
 * Key-record storage on the SPL Record program, with no custom program.
 *
 * - A record is a Record account: a 33-byte header (version, authority) and
 *   the record bytes. A payer creates it, writes it in chunks and finally
 *   hands its authority to the owner, which freezes the bytes.
 * - The owner's pointer is a second Record account at
 *   `createWithSeed(owner, STORAGE_POINTER_SEED, Record)`, controlled by the owner. It
 *   names the current record and the SHA-256 of its bytes.
 * - Publication is a few instructions the owner signs in one transaction:
 *   write the pointer and close the replaced record, whose rent goes to the
 *   owner.
 *
 * The Record program enforces only "the authority writes and closes". Every
 * other rule lives here: readers check the pointer's owner and authority, the
 * record's authority and the hash before trusting a record.
 */
import { createHash } from "node:crypto";
import {
  AccountRole,
  createAddressWithSeed,
  fetchEncodedAccount,
  generateKeyPairSigner,
  getAddressDecoder,
  getAddressEncoder,
  type AccountMeta,
  type AccountSignerMeta,
  type Address,
  type GetAccountInfoApi,
  type Instruction,
  type MaybeEncodedAccount,
  type Rpc,
  type TransactionSigner,
} from "@solana/kit";
import { ByteReader, ByteWriter, bytesEqual } from "../bytes.js";
import {
  MAX_RECORD_DATA_SIZE,
  RECORD_HEADER_SIZE,
  RECORD_PROGRAM_ADDRESS,
  SYSTEM_PROGRAM_ADDRESS,
  decodeRecordAccount,
  recordCloseInstruction,
  recordInitializeInstruction,
  recordSetAuthorityInstruction,
  recordWriteInstruction,
} from "./program.js";

/**
 * Bytes per `Write`, so each upload transaction stays under 1,232 bytes with
 * compute budget instructions and a separate fee payer.
 */
export const STORAGE_CHUNK_SIZE = 768;
/** Seed of the owner's pointer, `createWithSeed(owner, STORAGE_POINTER_SEED, Record)`. */
export const STORAGE_POINTER_SEED = "key-record-pointer";
/** `SKRPTR02`, current record, data hash. */
export const STORAGE_POINTER_DATA_SIZE = 8 + 32 + 32;

const SYSTEM_CREATE_ACCOUNT_DISCRIMINATOR = 0;
const SYSTEM_TRANSFER_DISCRIMINATOR = 2;
const SYSTEM_ALLOCATE_WITH_SEED_DISCRIMINATOR = 9;
const SYSTEM_ASSIGN_WITH_SEED_DISCRIMINATOR = 10;
const addressEncoder = getAddressEncoder();
const addressDecoder = getAddressDecoder();
const utf8Encoder = new TextEncoder();
const STORAGE_POINTER_MAGIC = utf8Encoder.encode("SKRPTR02");

/** What the owner's pointer says about its current record. */
export interface StoragePointer {
  readonly currentRecordAddress: Address;
  /** SHA-256 of the current record's bytes. */
  readonly dataHash: Uint8Array;
}

export interface RecordUpload {
  /** The new record account. */
  readonly address: Address;
  /**
   * Send each entry as its own transaction, in order. The first creates the
   * record, the last hands its authority to the owner and freezes the bytes.
   */
  readonly transactions: readonly (readonly Instruction[])[];
  /**
   * Cancels the upload before its last transaction: the payer signs and gets
   * the rent back. Afterwards only the owner can close it.
   */
  readonly closeInstruction: Instruction;
}

/** The current published record of an owner, read through its pointer. */
export interface PublishedRecord {
  readonly address: Address;
  readonly bytes: Uint8Array;
}

/** Any `@solana/kit` RPC that can read accounts. */
export type StorageRpc = Rpc<GetAccountInfoApi>;

/** The rent-exempt minimum for `space` bytes at the default rent rate. */
export function rentExemptLamports(space: number): bigint {
  return BigInt(space + 128) * 6960n;
}

export function storagePointerAddress(owner: Address): Promise<Address> {
  return createAddressWithSeed({
    baseAddress: owner,
    programAddress: RECORD_PROGRAM_ADDRESS,
    seed: STORAGE_POINTER_SEED,
  });
}

/** SHA-256 of the record bytes; the pointer stores it. */
export function storageDataHash(bytes: Uint8Array): Uint8Array {
  return Uint8Array.from(createHash("sha256").update(bytes).digest());
}

export function encodeStoragePointer(pointer: StoragePointer): Uint8Array {
  return new ByteWriter()
    .bytes(STORAGE_POINTER_MAGIC)
    .bytes(addressEncoder.encode(pointer.currentRecordAddress))
    .bytes(pointer.dataHash)
    .finish();
}

export function decodeStoragePointer(bytes: Uint8Array): StoragePointer {
  const reader = new ByteReader(bytes, "storage pointer");
  if (!bytesEqual(reader.bytes(8, "magic"), STORAGE_POINTER_MAGIC)) {
    throw new Error("not a storage pointer");
  }
  const currentRecordAddress = addressDecoder.decode(
    reader.bytes(32, "current record"),
  );
  const dataHash = reader.bytes(32, "data hash");
  reader.end();
  return { currentRecordAddress, dataHash };
}

/** Reads at `confirmed`, so a record published in a confirmed transaction is visible. */
function fetchAccount(
  rpc: StorageRpc,
  accountAddress: Address,
): Promise<MaybeEncodedAccount> {
  return fetchEncodedAccount(rpc, accountAddress, { commitment: "confirmed" });
}

/** A Record account whose authority is `authority`, or an error. */
async function fetchRecordData(
  rpc: StorageRpc,
  recordAddress: Address,
  authority: Address,
  label: string,
): Promise<Uint8Array> {
  const recordAccount = await fetchAccount(rpc, recordAddress);
  if (
    !recordAccount.exists ||
    recordAccount.programAddress !== RECORD_PROGRAM_ADDRESS
  ) {
    throw new Error(`missing ${label} or not a Record account`);
  }
  const decodedRecord = decodeRecordAccount(recordAccount.data);
  if (decodedRecord.authority !== authority) {
    throw new Error(`${label} is not controlled by ${authority}`);
  }
  return decodedRecord.data;
}

export async function fetchStoragePointer(
  rpc: StorageRpc,
  owner: Address,
): Promise<StoragePointer | undefined> {
  const pointerAccount = await fetchAccount(
    rpc,
    await storagePointerAddress(owner),
  );
  if (
    !pointerAccount.exists ||
    pointerAccount.programAddress !== RECORD_PROGRAM_ADDRESS
  ) {
    return undefined;
  }
  const decodedPointerAccount = decodeRecordAccount(pointerAccount.data);
  if (decodedPointerAccount.authority !== owner) {
    throw new Error(`storage pointer is not controlled by ${owner}`);
  }
  return decodeStoragePointer(decodedPointerAccount.data);
}

/**
 * `owner`'s current published record, or undefined before its first
 * publication. The record must be frozen under the owner and hash to the
 * pointer's data hash; anything else is an invalid state.
 */
export async function fetchPublishedRecord(
  rpc: StorageRpc,
  owner: Address,
): Promise<PublishedRecord | undefined> {
  const pointer = await fetchStoragePointer(rpc, owner);
  if (pointer === undefined) return undefined;
  const recordBytes = await fetchRecordData(
    rpc,
    pointer.currentRecordAddress,
    owner,
    "current record",
  );
  if (!bytesEqual(storageDataHash(recordBytes), pointer.dataHash)) {
    throw new Error("the current record does not match its pointer's hash");
  }
  return { address: pointer.currentRecordAddress, bytes: recordBytes };
}

function systemInstruction(
  accounts: readonly AccountMeta[],
  instructionData: Uint8Array,
): Instruction {
  return {
    programAddress: SYSTEM_PROGRAM_ADDRESS,
    accounts,
    data: instructionData,
  };
}

/** bincode `String`: u64 length, then UTF-8 bytes. */
function encodeSeedBytes(seed: string): Uint8Array {
  const utf8Bytes = utf8Encoder.encode(seed);
  return new ByteWriter()
    .u64(BigInt(utf8Bytes.length))
    .bytes(utf8Bytes)
    .finish();
}

/**
 * Upload separately; publication requires the owner. `payer` funds the record
 * and signs every transaction. The payer gets the rent back only by cancelling
 * the upload before its last transaction; once a later publication replaces
 * the record, its rent goes to the owner.
 */
export async function prepareRecordUpload(
  input: Readonly<{
    owner: Address;
    payer: TransactionSigner;
    bytes: Uint8Array;
  }>,
): Promise<RecordUpload> {
  if (input.bytes.length === 0 || input.bytes.length > MAX_RECORD_DATA_SIZE) {
    throw new Error(
      "record length must be between 1 byte and the account limit",
    );
  }
  const recordKeypairSigner = await generateKeyPairSigner();
  const payerMeta = {
    address: input.payer.address,
    role: AccountRole.WRITABLE_SIGNER,
    signer: input.payer,
  } satisfies AccountSignerMeta;
  // The payer is the record's authority until the last transaction.
  const uploadAuthorityMeta = {
    address: input.payer.address,
    role: AccountRole.READONLY_SIGNER,
    signer: input.payer,
  } satisfies AccountSignerMeta;
  const recordAccountSpace = RECORD_HEADER_SIZE + input.bytes.length;
  const transactions: Instruction[][] = [
    [
      systemInstruction(
        [
          payerMeta,
          {
            address: recordKeypairSigner.address,
            role: AccountRole.WRITABLE_SIGNER,
            signer: recordKeypairSigner,
          } satisfies AccountSignerMeta,
        ],
        new ByteWriter()
          .u32(SYSTEM_CREATE_ACCOUNT_DISCRIMINATOR)
          .u64(rentExemptLamports(recordAccountSpace))
          .u64(BigInt(recordAccountSpace))
          .bytes(addressEncoder.encode(RECORD_PROGRAM_ADDRESS))
          .finish(),
      ),
      recordInitializeInstruction(
        recordKeypairSigner.address,
        input.payer.address,
      ),
    ],
  ];
  for (
    let offset = 0;
    offset < input.bytes.length;
    offset += STORAGE_CHUNK_SIZE
  ) {
    const chunk = input.bytes.subarray(offset, offset + STORAGE_CHUNK_SIZE);
    transactions.push([
      recordWriteInstruction(
        recordKeypairSigner.address,
        uploadAuthorityMeta,
        offset,
        chunk,
      ),
    ]);
  }
  // Handing the authority to the owner freezes the bytes for approval.
  transactions
    .at(-1)
    ?.push(
      recordSetAuthorityInstruction(
        recordKeypairSigner.address,
        uploadAuthorityMeta,
        input.owner,
      ),
    );
  return {
    address: recordKeypairSigner.address,
    transactions,
    closeInstruction: recordCloseInstruction(
      recordKeypairSigner.address,
      uploadAuthorityMeta,
      input.payer.address,
    ),
  };
}

/**
 * Throws unless `uploadAddress` is complete, frozen under `owner` and holds
 * exactly `expectedBytes`. Approvers run this before co-signing a publication:
 * once the owner is the authority only the owner can change the bytes, so what
 * they checked is what gets published.
 */
export async function checkUploadedRecord(
  rpc: StorageRpc,
  owner: Address,
  uploadAddress: Address,
  expectedBytes: Uint8Array,
): Promise<void> {
  const uploadedBytes = await fetchRecordData(
    rpc,
    uploadAddress,
    owner,
    "uploaded record",
  );
  if (!bytesEqual(uploadedBytes, expectedBytes)) {
    throw new Error("the uploaded record does not hold the approved bytes");
  }
}

/**
 * The owner's publication of an uploaded record: the instructions it signs in
 * one transaction. The first publication creates the pointer; a replacement
 * rewrites it and closes `predecessorAddress`, the record it replaces, whose
 * rent goes to the owner. The pointer records the hash of `recordBytes`, so
 * readers reject anything else; approvers run `checkUploadedRecord` first.
 *
 * The instructions depend only on the input, so an approver can build them
 * again and compare them with what it is asked to sign. The Record program
 * rejects the transaction unless the upload is frozen under the owner. A
 * first publication fails if the pointer exists, and a replacement fails if
 * `predecessorAddress` is no longer a record of the owner, which stops a stale
 * or repeated publication.
 */
export async function publishRecordInstructions(
  input: Readonly<{
    owner: Address;
    /** The uploaded record account to publish. */
    uploadAddress: Address;
    /** The current published record, undefined for the first publication. */
    predecessorAddress: Address | undefined;
    recordBytes: Uint8Array;
  }>,
): Promise<Instruction[]> {
  const { owner, uploadAddress, predecessorAddress, recordBytes } = input;
  if (predecessorAddress === uploadAddress) {
    throw new Error("cannot replace a record with itself");
  }
  const ownerSignerMeta = {
    address: owner,
    role: AccountRole.READONLY_SIGNER,
  };
  const pointerAddress = await storagePointerAddress(owner);
  const encodedPointer = encodeStoragePointer({
    currentRecordAddress: uploadAddress,
    dataHash: storageDataHash(recordBytes),
  });
  // Setting the upload's authority to the owner it must already have changes
  // nothing, but the Record program rejects it unless the upload exists, is
  // initialized and is controlled by the owner. A publication therefore
  // cannot name a missing record or one its payer can still rewrite or close.
  const frozenCheckInstruction = recordSetAuthorityInstruction(
    uploadAddress,
    ownerSignerMeta,
    owner,
  );
  if (predecessorAddress !== undefined) {
    return [
      frozenCheckInstruction,
      recordWriteInstruction(
        pointerAddress,
        ownerSignerMeta,
        0,
        encodedPointer,
      ),
      recordCloseInstruction(predecessorAddress, ownerSignerMeta, owner),
    ];
  }
  // Transfer, allocate and assign instead of create, so lamports someone sent
  // to the pointer address cannot block the first publication. The transfer
  // is the full rent: reading the pointer's balance first would make the
  // instructions depend on an RPC read. Allocate fails if the pointer exists.
  const pointerAccountSpace = RECORD_HEADER_SIZE + STORAGE_POINTER_DATA_SIZE;
  const fundingOwnerMeta = {
    address: owner,
    role: AccountRole.WRITABLE_SIGNER,
  };
  const seededPointerAccounts = [
    { address: pointerAddress, role: AccountRole.WRITABLE },
    ownerSignerMeta,
  ];
  const encodedSeed = encodeSeedBytes(STORAGE_POINTER_SEED);
  const ownerBytes = addressEncoder.encode(owner);
  const recordProgramBytes = addressEncoder.encode(RECORD_PROGRAM_ADDRESS);
  return [
    systemInstruction(
      [
        fundingOwnerMeta,
        { address: pointerAddress, role: AccountRole.WRITABLE },
      ],
      new ByteWriter()
        .u32(SYSTEM_TRANSFER_DISCRIMINATOR)
        .u64(rentExemptLamports(pointerAccountSpace))
        .finish(),
    ),
    systemInstruction(
      seededPointerAccounts,
      new ByteWriter()
        .u32(SYSTEM_ALLOCATE_WITH_SEED_DISCRIMINATOR)
        .bytes(ownerBytes)
        .bytes(encodedSeed)
        .u64(BigInt(pointerAccountSpace))
        .bytes(recordProgramBytes)
        .finish(),
    ),
    systemInstruction(
      seededPointerAccounts,
      new ByteWriter()
        .u32(SYSTEM_ASSIGN_WITH_SEED_DISCRIMINATOR)
        .bytes(ownerBytes)
        .bytes(encodedSeed)
        .bytes(recordProgramBytes)
        .finish(),
    ),
    recordInitializeInstruction(pointerAddress, owner),
    frozenCheckInstruction,
    recordWriteInstruction(pointerAddress, ownerSignerMeta, 0, encodedPointer),
  ];
}

/**
 * The owner's removal of its published record: closes `currentRecordAddress`,
 * the record its pointer names, and the pointer itself. Both rents go to the
 * owner. The Record program rejects the transaction unless the owner is the
 * authority of both accounts. Afterwards the owner has no published record,
 * and a first publication can create the pointer again.
 */
export async function removeRecordInstructions(
  input: Readonly<{
    owner: Address;
    /** The current published record, as `fetchPublishedRecord` returns it. */
    currentRecordAddress: Address;
  }>,
): Promise<Instruction[]> {
  const { owner, currentRecordAddress } = input;
  const ownerSignerMeta = {
    address: owner,
    role: AccountRole.READONLY_SIGNER,
  };
  return [
    recordCloseInstruction(currentRecordAddress, ownerSignerMeta, owner),
    recordCloseInstruction(
      await storagePointerAddress(owner),
      ownerSignerMeta,
      owner,
    ),
  ];
}
