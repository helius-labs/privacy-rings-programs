// Chain side of the package. Reads accounts and builds the instructions of
// each role. No function here signs or sends.
import { getUserRecordAddress } from "@heliuslabs/spr/addresses";
import { getRegisterInstructionAsync } from "@heliuslabs/spr/instructions";
import { USER_REGISTRY_PROGRAM_ID } from "@heliuslabs/spr/interface";
import type { Bytes32, Bytes33 } from "@heliuslabs/spr/keypair";
import { fetchUserRecord } from "@heliuslabs/spr/wallet";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  RECORD_DATA_VERSION,
  RECORD_META_DATA_SIZE,
  RECORD_PROGRAM_ADDRESS,
  getCloseAccountInstruction,
  getInitializeInstruction,
  getRecordAddressWithSeed,
  getRecordDataDecoder,
  getRecordSize,
  getSetAuthorityInstruction,
  getWriteInstructionPlan,
} from "@solana-program/record";
import {
  SYSTEM_PROGRAM_ADDRESS,
  getAllocateInstruction,
  getAllocateWithSeedInstruction,
  getAssignInstruction,
  getTransferSolInstruction,
} from "@solana-program/system";
import {
  AccountRole,
  type Address,
  type ClientWithGetMinimumBalance,
  type Commitment,
  type Instruction,
  type InstructionPlan,
  type MessagePackerInstructionPlan,
  type ReadonlyUint8Array,
  type TransactionSigner,
  address,
  appendTransactionMessageInstructionPlan,
  assertMaxInstructionsPerTransaction,
  assertMessageCanAccommodateSize,
  createNoopSigner,
  fetchEncodedAccount,
  getProgramDerivedAddress,
  getTransactionMessageSize,
  getTransactionMessageSizeLimit,
  getU16Encoder,
  resolveMaxInstructionsPerTransaction,
  sequentialInstructionPlan,
} from "@solana/kit";

import type { Registered } from "./check.js";
import {
  type KeyRecord,
  Refusal,
  type RefusalCode,
  type Stored,
  type Wallet,
  addressCodec,
  decodeKeyRecord,
  encodeKeyRecord,
  refuseUnless,
} from "./record.js";
import type { Witness } from "./encryption.js";

/** The id the storage program declares. */
export const STORAGE_PROGRAM_ADDRESS = address("9WThrbBCBw1Mu9Tmbp31xJ641cqfKhMGK6JF8ZrDzJqK");
const PROOF_LENGTH = 192;
/** Discriminator byte of a record account. */
const [LIVE, CLOSED] = [1, 2];
/** Instruction tag, the first data byte. */
const [PUBLISH, CLOSE] = [0, 1];
/** Kind byte of a wallet, its index here. */
const WALLET_KINDS = ["none", "squadsSmartAccount", "squadsV4"] as const;
/** Discriminator and bump, the only data of a closed record account. */
const TOMBSTONE = 2;
/** Tombstone bytes, kind byte and settings address ahead of the key record. */
const PREFIX = TOMBSTONE + 1 + addressCodec.fixedSize;
/** Seed of the review account, with the upload address as base. */
const REVIEW_SEED = "key-record-review";

export type Rpc = Parameters<typeof fetchEncodedAccount>[0];

/**
 * What a reader, an approver and a close need. Each account read uses
 * `commitment`, `confirmed` when absent.
 */
export type ReadContext = Readonly<{ rpc: Rpc; commitment?: Commitment | undefined }>;

/** The one account read of the package, no read skips the commitment. */
const fetchAccount = ({ rpc, commitment = "confirmed" }: ReadContext, account: Address) =>
  fetchEncodedAccount(rpc, account, { commitment });

/**
 * Returns the proof of `publish` for the record bytes. Sees every secret
 * of `witness`.
 */
export type Prover = (record: ReadonlyUint8Array, witness: Witness) => Promise<Uint8Array>;

type Publication = Readonly<{
  vault: Address;
  upload: Address;
  record: KeyRecord;
  /** The program refuses a rotation under another wallet than the stored one. */
  wallet: Wallet;
  /** The vault has a registry entry, `update_keys` replaces `register`. */
  registered: boolean;
  /** Rent payer, the vault when absent. */
  payer?: Address | undefined;
  proof: Uint8Array;
}>;

/**
 * The uploader pays and writes. The vault gets the authority in the last
 * instruction, the publication needs it to close the upload.
 */
export async function uploadPlan(
  client: ClientWithGetMinimumBalance,
  input: {
    uploader: TransactionSigner;
    upload: TransactionSigner;
    vault: Address;
    bytes: ReadonlyUint8Array;
  },
): Promise<InstructionPlan> {
  const { uploader, upload, vault, bytes } = input;
  const target = { recordAccount: upload.address, authority: uploader };
  return sequentialInstructionPlan([
    // 1. Create the account. The uploader is the authority and writes step 2.
    await recordCreation(client, { payer: uploader, base: upload, dataLength: bytes.length }),
    // 2. Write the bytes, split over as many transactions as they need.
    getWriteInstructionPlan({ ...target, data: bytes }),
    // 3. Hand the authority to the vault.
    getSetAuthorityInstruction({ ...target, newAuthority: vault }),
  ]);
}

/**
 * The uploader pays, writes and keeps the authority. The upload keypair signs
 * as the address base, and no other party creates the review account.
 */
export async function reviewPlan(
  client: ClientWithGetMinimumBalance,
  input: { uploader: TransactionSigner; upload: TransactionSigner; copy: ReadonlyUint8Array },
): Promise<InstructionPlan> {
  const { uploader, upload, copy } = input;
  return sequentialInstructionPlan([
    await recordCreation(client, {
      payer: uploader,
      base: upload,
      seed: REVIEW_SEED,
      dataLength: copy.length,
    }),
    getWriteInstructionPlan({
      recordAccount: await reviewAddress(upload.address),
      authority: uploader,
      data: copy,
    }),
  ]);
}

/** The review copy of `upload`. Refuses an account with no copy. */
export async function fetchReview(source: ReadContext, upload: Address) {
  const account = await reviewAddress(upload);
  return (await fetchRecordData(source, account, "InvalidRecordAccount")).payload;
}

/**
 * Creates an SPL Record account of `payer` at `base`, or at its `seed` address.
 * An address with lamports refuses `CreateAccount` and passes the steps here.
 */
async function recordCreation(
  client: ClientWithGetMinimumBalance,
  input: Readonly<{
    payer: TransactionSigner;
    base: TransactionSigner;
    seed?: string;
    dataLength: number;
  }>,
): Promise<MessagePackerInstructionPlan> {
  const { payer, base, seed, dataLength } = input;
  const space = getRecordSize(dataLength);
  const programAddress = RECORD_PROGRAM_ADDRESS;
  const recordAccount =
    seed === undefined
      ? base.address
      : await getRecordAddressWithSeed({ baseAddress: base.address, seed });
  return onePacket(
    sequentialInstructionPlan([
      // 1. The full rent. A balance read is stale when the plan is sent, and
      //    the close returns each lamport above the rent.
      getTransferSolInstruction({
        source: payer,
        destination: recordAccount,
        amount: await client.getMinimumBalance(Number(space)),
      }),
      // 2. Size and assign. `AllocateWithSeed` does both.
      ...(seed === undefined
        ? [
            getAllocateInstruction({ newAccount: base, space }),
            getAssignInstruction({ account: base, programAddress }),
          ]
        : [
            getAllocateWithSeedInstruction({
              newAccount: recordAccount,
              baseAccount: base,
              base: base.address,
              seed,
              space,
              programAddress,
            }),
          ]),
      // 3. The payer is the record authority.
      getInitializeInstruction({ recordAccount, authority: payer.address }),
    ]),
  );
}

function onePacket(plan: InstructionPlan): MessagePackerInstructionPlan {
  return {
    kind: "messagePacker",
    planType: "instructionPlan",
    getMessagePacker() {
      let packed = false;
      return {
        done: () => packed,
        packMessageToCapacity(message, config) {
          const next = appendTransactionMessageInstructionPlan(plan, message);
          assertMaxInstructionsPerTransaction(
            next.instructions.length,
            resolveMaxInstructionsPerTransaction(config?.maxInstructions),
          );
          assertMessageCanAccommodateSize({
            currentSize: getTransactionMessageSize(message),
            nextSize: getTransactionMessageSize(next),
            sizeLimit: getTransactionMessageSizeLimit(next),
          });
          packed = true;
          return next;
        },
      };
    },
  };
}

/** Registry entries of `owners`. An owner with no entry has no map key. */
export async function fetchRegistry(
  source: ReadContext,
  owners: readonly Address[],
): Promise<Map<Address, Registered>> {
  // The registry client takes its own account shape.
  const getAccount = async (account: Address) => {
    const found = await fetchState(source, { account, program: USER_REGISTRY_PROGRAM_ID });
    if (!found) return undefined;
    return { ...found, owner: found.programAddress, data: Uint8Array.from(found.data) };
  };
  // The registry client wraps a refusal of `getAccount` in its own error.
  const reads = owners.map((owner) =>
    fetchUserRecord({ rpc: { getAccount }, owner }).catch((error: unknown) => {
      throw error instanceof Error && error.cause instanceof Refusal ? error.cause : error;
    }),
  );
  return new Map(
    (await Promise.all(reads)).flatMap((entry) => (entry ? [[entry.owner, entry]] : [])),
  );
}

/** Record account of a vault, the PDA `[b"record", vault]`. */
export function recordAddress(vault: Address) {
  return getProgramDerivedAddress({
    programAddress: STORAGE_PROGRAM_ADDRESS,
    seeds: ["record", addressCodec.encode(vault)],
  });
}

/** The current record of the vault with its wallet, `undefined` with none. */
export async function fetchRecord(
  source: ReadContext,
  vault: Address,
): Promise<Stored | undefined> {
  // 1. An empty account means no record.
  const [account, bump] = await recordAddress(vault);
  const found = await fetchState(source, { account, program: STORAGE_PROGRAM_ADDRESS });
  if (!found) return undefined;
  const [discriminator, storedBump] = found.data;
  // 2. A closed record account stays closed and has its own refusal.
  if (discriminator === CLOSED && storedBump === bump && found.data.length === TOMBSTONE) {
    throw new Refusal("RecordClosed");
  }
  // 3. Live with the canonical bump. The wallet and the key record follow.
  const live = discriminator === LIVE && storedBump === bump && found.data.length >= PREFIX;
  refuseUnless(live, "InvalidRecordAccount");
  const wallet = storedWallet(found.data.subarray(TOMBSTONE, PREFIX));
  return { wallet, record: decodeKeyRecord(found.data.subarray(PREFIX)) };
}

/** Refuses an unknown kind, and kind `none` with a settings address. */
function storedWallet(bytes: ReadonlyUint8Array): Wallet {
  const kind = WALLET_KINDS[bytes[0]!];
  refuseUnless(kind !== undefined, "InvalidRecordAccount");
  if (kind !== "none") return { kind, settings: addressCodec.decode(bytes, 1) };
  refuseUnless(
    bytes.subarray(1).every((byte) => byte === 0),
    "InvalidRecordAccount",
  );
  return { kind };
}

/** The registry instruction, `publish` and the close of the upload. */
export async function publicationInstructions(input: Publication): Promise<Instruction[]> {
  const { vault, upload, record, wallet, payer = vault } = input;
  const proof = checkedProof(input.proof);
  const settings = wallet.kind === "none" ? [] : [wallet.settings];
  const [recordAccount] = await recordAddress(vault);
  const userRecords = await Promise.all(
    record.entries.map(({ holder }) => getUserRecordAddress(holder)),
  );
  return [
    // 1. Publish the shared viewing key in the user registry.
    await registryInstruction({ ...input, payer }),
    // 2. `publish`. The vault signs the hash the program compares with the
    //    upload. The registry account of the vault follows, then the settings
    //    account of a Squads wallet, then one of each holder in entry order.
    {
      programAddress: STORAGE_PROGRAM_ADDRESS,
      accounts: [
        { address: payer, role: AccountRole.WRITABLE_SIGNER },
        { address: vault, role: AccountRole.READONLY_SIGNER },
        { address: recordAccount, role: AccountRole.WRITABLE },
        { address: upload, role: AccountRole.READONLY },
        { address: SYSTEM_PROGRAM_ADDRESS, role: AccountRole.READONLY },
        { address: await getUserRecordAddress(vault), role: AccountRole.READONLY },
        ...[...settings, ...userRecords].map((address) => ({
          address,
          role: AccountRole.READONLY,
        })),
      ],
      data: Uint8Array.from([
        PUBLISH,
        ...sha256(encodeKeyRecord(record)),
        ...proof,
        WALLET_KINDS.indexOf(wallet.kind),
      ]),
    },
    // 3. Close the upload, its rent goes to the payer.
    closeRecord({ vault, recordAccount: upload, receiver: payer }),
  ];
}

/**
 * Permanent. The program closes only a record at `epoch`, a rotation after
 * the approval voids the close.
 */
export async function closeInstructions(
  input: Readonly<{ vault: Address; epoch: number; recipient?: Address | undefined }>,
): Promise<Instruction[]> {
  const { vault, epoch, recipient = vault } = input;
  const [recordAccount] = await recordAddress(vault);
  return [
    {
      programAddress: STORAGE_PROGRAM_ADDRESS,
      accounts: [
        { address: vault, role: AccountRole.READONLY_SIGNER },
        { address: recordAccount, role: AccountRole.WRITABLE },
        { address: recipient, role: AccountRole.WRITABLE },
      ],
      data: Uint8Array.from([CLOSE, ...getU16Encoder().encode(epoch)]),
    },
  ];
}

/**
 * Approver. Builds the close of an upload that no publication closed, the
 * vault signs it. `recipient` gets the rent, the vault when absent.
 */
export async function closeKeyRecordUploadInstructions(
  context: ReadContext,
  input: Readonly<{ vault: Address; upload: Address; recipient?: Address | undefined }>,
): Promise<Instruction[]> {
  const { vault, upload, recipient = vault } = input;
  // Only an SPL Record account with the vault as authority closes.
  const { authority } = await fetchRecordData(context, upload, "UploadNotFrozen");
  refuseUnless(authority === vault, "UploadNotFrozen");
  return [closeRecord({ vault, recordAccount: upload, receiver: recipient })];
}

/**
 * Uploader. Builds the close of the review account of `upload`, the uploader
 * signs it. `recipient` gets the rent, the uploader when absent.
 */
export async function closeKeyRecordReviewInstructions(
  input: Readonly<{
    upload: Address;
    uploader: TransactionSigner;
    recipient?: Address | undefined;
  }>,
): Promise<Instruction[]> {
  const { upload, uploader, recipient = uploader.address } = input;
  const recordAccount = await reviewAddress(upload);
  return [getCloseAccountInstruction({ recordAccount, authority: uploader, receiver: recipient })];
}

/** Refuses bytes other than a proof of `publish`. */
export function checkedProof(proof: Uint8Array): Uint8Array {
  if (!(proof instanceof Uint8Array) || proof.length !== PROOF_LENGTH) {
    throw new RangeError("proof length");
  }
  return proof;
}

const reviewAddress = (upload: Address) =>
  getRecordAddressWithSeed({ baseAddress: upload, seed: REVIEW_SEED });

/** An SPL Record account with version byte `1`, another account refuses. */
async function fetchRecordData(source: ReadContext, account: Address, code: RefusalCode) {
  const found = await fetchAccount(source, account);
  const owned = found.exists && found.programAddress === RECORD_PROGRAM_ADDRESS;
  refuseUnless(owned && found.data.length >= RECORD_META_DATA_SIZE, code);
  const data = getRecordDataDecoder().decode(found.data);
  refuseUnless(data.version === RECORD_DATA_VERSION, code);
  return data;
}

/** An unfunded address or an empty System account can get the first record. */
async function fetchState(
  source: ReadContext,
  { account, program }: Record<"account" | "program", Address>,
) {
  const found = await fetchAccount(source, account);
  if (
    !found.exists ||
    (found.programAddress === SYSTEM_PROGRAM_ADDRESS &&
      found.data.length === 0 &&
      !found.executable)
  )
    return undefined;
  refuseUnless(found.programAddress === program, "InvalidRecordAccount");
  return found;
}

/** `register` for a vault with no registry entry, else `update_keys`. */
async function registryInstruction(
  input: Pick<Publication, "vault" | "record" | "registered"> & Readonly<{ payer: Address }>,
): Promise<Instruction> {
  const { vault, payer, record, registered } = input;
  if (!registered) {
    return getRegisterInstructionAsync({
      owner: vault,
      payer,
      nullifierPublicKey: record.nullifierPubkey as Bytes32,
      viewingPublicKey: record.sharedViewingPubkey as Bytes33,
    });
  }
  return {
    programAddress: USER_REGISTRY_PROGRAM_ID,
    accounts: [
      { address: await getUserRecordAddress(vault), role: AccountRole.WRITABLE },
      { address: vault, role: AccountRole.READONLY_SIGNER },
    ],
    // `update_keys`, tag 2 with the viewing key alone. `register` sets the
    // nullifier key once, and the registry has no update for it.
    data: Uint8Array.from([2, ...record.sharedViewingPubkey]),
  };
}

/** SPL Record `CloseAccount` by the vault, with no signer attached. */
function closeRecord({
  vault,
  ...accounts
}: Record<"vault" | "recordAccount" | "receiver", Address>): Instruction {
  return detached(getCloseAccountInstruction({ ...accounts, authority: createNoopSigner(vault) }));
}

/** Drops attached signers for the caller's own vault signer. */
function detached(instruction: Instruction): Instruction {
  const accounts = instruction.accounts?.map(({ address, role }) => ({ address, role })) ?? [];
  return { ...instruction, accounts };
}
