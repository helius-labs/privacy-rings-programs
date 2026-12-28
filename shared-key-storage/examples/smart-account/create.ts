/**
 * Creates a private Squads smart account for three members, Keypair 1, Keypair 2 and
 * Keypair 3, with threshold 2, and publishes its first key record. The record
 * holds one shared viewing key, encrypted to each member's ML-KEM key.
 *
 * All members belong to one entity. Keypair 1's client creates the account and
 * proposes the key record; Keypair 2's client checks what it is asked to sign, to
 * catch a faulty or compromised client before the record is published.
 *
 * Keypair 1:
 * 1. Assemble the signers: each member's signer address and ML-KEM public
 *    key come from its shielded keypair (`memberToKeyRecipient`).
 * 2. Encrypt: `createKeyRecord` generates the shared viewing key and the
 *    nullifier secret and encrypts them to every signer. It creates the
 *    Squads account and funds the vault, which pays the rent of its user
 *    registry record and storage pointer.
 * 3. Upload: `prepareKeyRecordUpload` splits the record into transactions
 *    that fit 1,232 bytes and freezes the Record account under the vault.
 * 4. Propose: it builds the Register instruction
 *    (`createKeyRecordInstructions` inside `executeTransactionSyncV2`) and
 *    hands the record, the upload and the instruction to Keypair 2.
 *
 * Keypair 2:
 * 5. Check: the upload (`checkProposedKeyRecord`), that its own entry
 *    decrypts (`checkMemberEntryDecrypts`) and that the instruction is the
 *    one it builds itself from the record (`checkInstructionsMatch`).
 *
 * Both:
 * 6. Register: Keypair 1 and Keypair 2 co-sign and Keypair 1 sends. The vault registers the
 *    shared keys in the user registry and publishes the record.
 * 7. Recover: a member decrypts its entry of the published record
 *    (`fetchCurrentKeyRecord`, `recoverVaultSecrets`).
 *
 * Run: pnpm smart-account-create
 */
import { createNoopSigner } from "@solana/kit";
import {
  checkInstructionsMatch,
  checkMemberEntryDecrypts,
  checkProposedKeyRecord,
  createKeyRecord,
  destroyVaultSecrets,
  fetchCurrentKeyRecord,
  memberToKeyRecipient,
  prepareKeyRecordUpload,
  recoverVaultSecrets,
  storagePointerAddress,
} from "@heliuslabs/shared-key-storage";
import {
  nextSmartAccount,
  smartAccountCreateInstruction,
} from "../helpers/smart-account/create.js";
import { ALL_PERMISSIONS } from "../helpers/smart-account/program.js";
import { registerSmartAccountVaultInstruction } from "../helpers/smart-account/register.js";
import {
  VAULT_SOL,
  connect,
  send,
  sendUpload,
  transferSol,
} from "../common.js";

const session = await connect();
const { client, rpc, wallet, keypair1, keypair2, keypair3 } = session;
const members = [keypair1, keypair2, keypair3];

// Keypair 1: 1. Assemble the signers.
const signers = members.map((member) => ({
  ...memberToKeyRecipient(member),
  permissions: ALL_PERMISSIONS,
}));

// Keypair 1: 2. Encrypt the shared keys to every signer, then create the account.
const account = await nextSmartAccount(client);
const { settings, vault } = account;
const record = createKeyRecord({ accountId: settings, recipients: signers });
const create = await smartAccountCreateInstruction({
  creator: wallet,
  account,
  signers,
  threshold: 2,
});
console.log(
  `created smart account ${settings}: ${await send(rpc, wallet, [
    create,
    transferSol(wallet, vault, VAULT_SOL),
  ])}`,
);

// Keypair 1: 3. Upload the record and freeze it under the vault.
const upload = await prepareKeyRecordUpload({ vault, payer: wallet, record });
await sendUpload(session, upload);

// Keypair 1: 4. Propose the Register instruction.
const approvers = [keypair1, keypair2];
const register = await registerSmartAccountVaultInstruction({
  client,
  settings,
  approvers: approvers.map((approver) => approver.signer),
  record,
  upload: upload.address,
});

// Keypair 2: 5. Check the proposal before co-signing. It builds the Register
// instruction itself from the record and compares it.
await checkProposedKeyRecord({
  client,
  accountId: settings,
  vault,
  record,
  uploadAddress: upload.address,
});
checkMemberEntryDecrypts(record, keypair2);
const expected = await registerSmartAccountVaultInstruction({
  client,
  settings,
  approvers: approvers.map((each) => createNoopSigner(each.signer.address)),
  record,
  upload: upload.address,
});
checkInstructionsMatch([expected], [register]);
console.log("Keypair 2 checked the record and the instruction");

// 6. Register.
console.log(
  `registered: ${await send(rpc, wallet, [register], { large: true })}`,
);

// 7. A member recovers the shared keys from the published record.
const published = await fetchCurrentKeyRecord(
  client,
  settings,
  vault,
  members.map((member) => member.signer.address),
);
const recovered = recoverVaultSecrets(published.record, keypair2);
console.log(
  `Keypair 2 recovered key record ${published.record.epoch}: ${recovered.viewingKeys.length} viewing key(s)`,
);
destroyVaultSecrets(recovered);

console.log(`settings: ${settings}`);
console.log(`vault:    ${vault}`);
console.log(`pointer:  ${await storagePointerAddress(vault)}`);
console.log(`record:   ${upload.address}`);
console.log(`next:     pnpm smart-account-rotate ${settings}`);
