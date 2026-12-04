// One call for each role of the key flow. Each call reads the chain state,
// runs the checks of its role and only then returns a record or instructions.
// A caller cannot reach a record or a publication past those checks.
// No call sends a transaction, the upload is a plan for the caller.
import type { NullifierKey } from "@heliuslabs/spr/keypair";
import {
  type Address,
  type ClientWithGetMinimumBalance,
  type Instruction,
  type InstructionPlan,
  type ReadonlyUint8Array,
  type TransactionSigner,
  bytesEqual,
} from "@solana/kit";

import { checkApproval, checkClose, checkRead, registeredHolders } from "./check.js";
import {
  type Stored,
  type Wallet,
  decodeKeyRecord,
  encodeKeyRecord,
  refuseUnless,
} from "./record.js";
import {
  type HolderKey,
  type Opened,
  checkHolderSet,
  decryptRecord,
  destroySecrets,
  encryptRecord,
  openReview,
  sealReview,
} from "./encryption.js";
import {
  type Prover,
  type ReadContext,
  checkedProof,
  closeInstructions,
  fetchRecord,
  fetchRegistry,
  fetchReview,
  publicationInstructions,
  reviewPlan,
  uploadPlan,
} from "./store.js";

/**
 * What a creator and a rotator need. `client` gives the upload rent, `prover`
 * sees every secret of the record.
 */
export type EncryptContext = ReadContext &
  Readonly<{ client: ClientWithGetMinimumBalance; prover: Prover }>;

/**
 * What a creator or a rotator hands on. The approvers read `record` from the
 * review copy, and a listed holder opens it.
 */
export type Proposal = Readonly<{
  /** The bytes the publication hash names. */
  record: Uint8Array;
  proof: Uint8Array;
  upload: Address;
  /** The uploader sends it after the approval and ahead of the execute. */
  plan: InstructionPlan;
  /**
   * The uploader sends it ahead of the approval, it writes the review copy.
   * Absent at a create with a supplied nullifier secret.
   */
  review: InstructionPlan | undefined;
}>;

/** `upload` is a fresh keypair, the account that carries the record bytes. */
type Encrypting = Readonly<{
  vault: Address;
  holders: readonly Address[];
  uploader: TransactionSigner;
  upload: TransactionSigner;
}>;

/**
 * `floor` is the lowest epoch the reader accepts from the RPC. `holders` is
 * the wallet members now, a record with another holder set then refuses.
 */
type Reading = Readonly<{
  vault: Address;
  floor: number;
  holders?: readonly Address[] | undefined;
}>;

/**
 * `holders` is the holder set after the publication. `record` is the encoded
 * record of the proposal, `upload` the address its bytes go to later.
 */
type Publishing = Readonly<{
  vault: Address;
  /**
   * The wallet the approver knows behind the vault. A create stores it, and
   * a rotation refuses when the stored wallet differs.
   */
  wallet: Wallet;
  holders: readonly Address[];
  record: ReadonlyUint8Array;
  upload: Address;
  proof: Uint8Array;
  /** Rent payer, the vault when absent. */
  payer?: Address | undefined;
  /** An approver with an entry also opens the record. */
  approver?: HolderKey | undefined;
}>;

/**
 * Creator. Encrypts epoch `0` to the registered viewing keys of `holders`. A
 * vault with a registry entry needs `nullifier`, the secret behind that entry.
 */
export async function createKeyRecord(
  context: EncryptContext,
  input: Encrypting & Readonly<{ nullifier?: NullifierKey | undefined }>,
): Promise<Proposal> {
  // A holder set no record can list refuses ahead of the chain reads.
  checkHolderSet(input.holders);
  return propose(context, input);
}

/**
 * Rotator, the holder `rotator`. Recovers the current secrets and encrypts the
 * next epoch to `holders`, the set after the rotation.
 */
export async function rotatedKeyRecord(
  context: EncryptContext,
  input: Encrypting & Readonly<{ rotator: HolderKey; floor: number }>,
): Promise<Proposal> {
  // The read takes no holder set. `holders` is the next set, and a wallet
  // whose members left the record must still rotate.
  const { vault, floor, rotator, uploader, upload } = input;
  const encrypting = { vault, holders: [...input.holders], uploader, upload };
  // A holder set no record can list refuses ahead of the recover.
  checkHolderSet(encrypting.holders);
  const reading = { vault, floor, member: { ...rotator } };
  const rotation = await withRecordKeys(context, reading, (previous) =>
    propose(context, encrypting, previous),
  );
  return rotation.result;
}

/**
 * Approver. Checks the record bytes against the chain state, then builds the
 * publication. The vault signs the result, and the payer signs it too.
 */
export async function publishKeyRecordInstructions(
  context: ReadContext,
  input: Publishing,
): Promise<Instruction[]> {
  const { vault, upload, payer, approver } = input;
  const holders = [...input.holders];
  // Copies ahead of the first await. The checks and the signed bytes read
  // them, and a later change by the caller reaches neither.
  const proof = Uint8Array.from(checkedProof(input.proof));
  const wallet = { ...input.wallet };
  // 1. The publication names the hash of the decoded record, and the program
  //    refuses other bytes.
  const record = decodeKeyRecord(Uint8Array.from(input.record));
  // 2. The current record and the registry entries of the new holder set.
  const previous = await fetchRecord(context, vault);
  const registry = await fetchRegistry(context, [vault, ...holders]);
  // 3. Refuse wrong holders, keys or history ahead of any instruction.
  checkApproval({ record, vault, holders, registry, previous, wallet, approver });
  // 4. An unregistered vault registers its keys in the same list. After
  //    step 3 `wallet` is the stored wallet of a rotation.
  const registered = registry.has(vault);
  return publicationInstructions({ vault, upload, record, wallet, registered, payer, proof });
}

/**
 * Approver. The record bytes of the review copy, plain at a create. The copy
 * has no tag, only the proposal check binds the bytes to the signed hash.
 * The read takes no holder set, a wallet whose members left the record reviews.
 */
export async function fetchProposedKeyRecord(
  context: ReadContext,
  input: Omit<Reading, "holders"> & Readonly<{ upload: Address; member: HolderKey }>,
): Promise<Uint8Array> {
  const { vault, floor } = input;
  const copy = await fetchReview(context, input.upload);
  // 1. A vault with no record has a plain copy.
  const stored = await checked(context, { vault, floor });
  if (!stored) return Uint8Array.from(copy);
  // 2. The current shared viewing secret opens the copy of a rotation.
  const secrets = decryptRecord(stored.record, input.member);
  try {
    return openReview(copy, secrets.viewing);
  } finally {
    destroySecrets(secrets);
  }
}

/**
 * Reader. The current record of the vault after the read checks, with the
 * wallet the program checks it against. `undefined` with no record.
 */
export async function fetchCurrentKeyRecord(
  context: ReadContext,
  input: Reading,
): Promise<Stored | undefined> {
  return checked(context, input);
}

/**
 * Holder. Opens the current record after the read checks. The caller
 * destroys the returned secrets.
 */
export async function recoverRecordKeys(
  context: ReadContext,
  input: Reading & Readonly<{ member: HolderKey }>,
): Promise<Opened> {
  const { record } = present(await checked(context, input));
  return { record, secrets: decryptRecord(record, input.member) };
}

/**
 * Holder. Opens the current record after the read checks, runs `use` and
 * destroys the secrets on every path. The caller stores `epoch` as its floor.
 */
export async function withRecordKeys<Result>(
  context: ReadContext,
  input: Reading & Readonly<{ member: HolderKey }>,
  use: (opened: Opened) => Result | Promise<Result>,
): Promise<Readonly<{ result: Result; epoch: number }>> {
  const opened = await recoverRecordKeys(context, input);
  try {
    return { result: await use(opened), epoch: opened.record.oldKeys.length };
  } finally {
    destroySecrets(opened.secrets);
  }
}

/**
 * Approver. Builds the permanent close of the current epoch, the vault signs
 * it. No registry check runs, a changed registry entry never blocks a close.
 */
export async function closeKeyRecordInstructions(
  context: ReadContext,
  input: Readonly<{
    vault: Address;
    floor?: number | undefined;
    /** Lamport recipient, the vault when absent. */
    recipient?: Address | undefined;
  }>,
): Promise<Instruction[]> {
  const { vault, floor = 0, recipient } = input;
  const { record } = present(await fetchRecord(context, vault));
  checkClose({ record, vault, floor });
  return closeInstructions({ vault, recipient, epoch: record.oldKeys.length });
}

/**
 * Encrypts a record, plans its upload and gets the proof. `previous` makes it a
 * rotation. The raw secrets reach the prover alone and are zeroed after it.
 */
async function propose(
  context: EncryptContext,
  input: Encrypting & Readonly<{ nullifier?: NullifierKey | undefined }>,
  previous?: Opened,
): Promise<Proposal> {
  const { vault, uploader, upload, nullifier } = input;
  // 1. The viewing key of each holder comes from the registry.
  const addresses = [...input.holders];
  const registry = await fetchRegistry(context, [vault, ...addresses]);
  const holders = registeredHolders(registry, addresses);
  // 2. A create needs a vault with no record.
  if (!previous) refuseUnless(!(await fetchRecord(context, vault)), "HistoryMismatch");
  // 3. A registered vault keeps its nullifier key. Refuse another secret
  //    here, ahead of the prover.
  const registered = registry.get(vault)?.nullifierPublicKey;
  const kept = (previous?.secrets.nullifier ?? nullifier)?.publicKey();
  refuseUnless(!registered || (!!kept && bytesEqual(registered, kept)), "RegistryMismatch");
  // 4. Encrypt. `witness` holds the raw secrets the prover needs.
  const { record, witness } = encryptRecord({ vault, holders, previous, nullifier });
  let bytes: Uint8Array;
  let proof: Uint8Array;
  try {
    // 5. Encode, prove and check the proof length ahead of the upload plan.
    //    The plan is built and never sent here.
    bytes = encodeKeyRecord(record);
    proof = checkedProof(await context.prover(bytes, witness));
  } finally {
    // 6. Zero the witness on every path, a prover failure included.
    Object.values(witness).forEach((secret) => secret.fill(0));
  }
  const plan = await uploadPlan(context.client, { uploader, upload, vault, bytes });
  // 7. Only the current holders open the review copy of a rotation. The copy
  //    of a create is plain, and a supplied nullifier secret gets no copy.
  const sealed = previous && sealReview(bytes, previous.record.sharedViewingPubkey);
  const copy = sealed ?? (nullifier ? undefined : bytes);
  const review = copy && (await reviewPlan(context.client, { uploader, upload, copy }));
  // 8. The caller owns `record`, the plans keep the bytes they send.
  return { record: Uint8Array.from(bytes), proof, upload: upload.address, plan, review };
}

/** The current record after the read checks, `undefined` with no record. */
async function checked(
  context: ReadContext,
  { vault, floor, holders }: Reading,
): Promise<Stored | undefined> {
  const stored = await fetchRecord(context, vault);
  if (!stored) {
    // A closed record leaves a tombstone, no record is under a floor above 0.
    refuseUnless(!(floor > 0), "StaleEpoch");
    return undefined;
  }
  const registered = (await fetchRegistry(context, [vault])).get(vault);
  checkRead({ record: stored.record, vault, registered, floor, holders });
  return stored;
}

/** A role that needs a current record refuses a vault with none. */
function present(stored: Stored | undefined): Stored {
  refuseUnless(stored !== undefined, "InvalidRecordAccount");
  return stored;
}
