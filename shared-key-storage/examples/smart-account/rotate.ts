/**
 * Rotates a private Squads smart account: replaces its third member and its
 * shared viewing key in one transaction. Keypair 3 leaves and Keypair 4 joins, or the
 * other way round if Keypair 4 is the member.
 *
 * All members belong to one entity. Keypair 1's client proposes the rotation;
 * Keypair 2's client checks what it is asked to sign, to catch a faulty or
 * compromised client before the record is published.
 *
 * Keypair 1:
 * 1. Assemble the signers: the signers that stay keep the ML-KEM key of their
 *    previous entry (`extractKeptKeyRecipients`); the joining member hands
 *    over its own (`memberToKeyRecipient`).
 * 2. Encrypt: it decrypts the published record and `rotateKeyRecord` builds
 *    the next one: a new shared viewing key for the next signers, the
 *    unchanged nullifier secret and every earlier viewing key.
 * 3. Upload: `prepareKeyRecordUpload` freezes the record under the vault. The
 *    current record stays published meanwhile.
 * 4. Propose: it builds the Rotate instructions
 *    (`updateKeyRecordInstructions` and the Squads settings change) and
 *    hands the record, the upload and the instructions to Keypair 2.
 *
 * Keypair 2:
 * 5. Check: the upload and the key history (`checkProposedKeyRecord`), that
 *    its own entry decrypts (`checkMemberEntryDecrypts`) and that the
 *    instructions are the rotation it agrees to.
 *
 * Both:
 * 6. Rotate: Keypair 1 and Keypair 2 co-sign and Keypair 1 sends one transaction. The vault
 *    sets the new viewing key in the user registry, publishes the new record
 *    and closes the old one; the signer is swapped.
 * 7. Recover: the joining member decrypts the new record, including the old
 *    viewing key.
 *
 * Run: pnpm smart-account-rotate <settings>
 */
import {
  checkMemberEntryDecrypts,
  checkProposedKeyRecord,
  destroyVaultSecrets,
  extractKeptKeyRecipients,
  fetchCurrentKeyRecord,
  memberToKeyRecipient,
  prepareKeyRecordUpload,
  recoverVaultSecrets,
  rotateKeyRecord,
} from "@heliuslabs/shared-key-storage";
import { fetchSettings } from "../helpers/smart-account/account.js";
import {
  ALL_PERMISSIONS,
  smartAccountAddress,
} from "../helpers/smart-account/program.js";
import {
  checkRotationInstructions,
  rotateSmartAccountInstructions,
} from "../helpers/smart-account/rotate.js";
import {
  addressArgument,
  connect,
  membersAmong,
  send,
  sendUpload,
} from "../common.js";

const settings = addressArgument("smart-account-rotate", "settings");

const session = await connect();
const { client, rpc, wallet, keypair1, keypair2, keypair3, keypair4 } = session;
const vault = await smartAccountAddress(settings);
const current = await fetchSettings(client, settings);
const { members } = membersAmong(
  session,
  current.signers.map((signer) => signer.key),
);
const [leaving, joining] = members.includes(keypair3)
  ? [keypair3, keypair4]
  : [keypair4, keypair3];
if (
  ![keypair1, keypair2, leaving].every((member) => members.includes(member))
) {
  throw new Error(`${settings} is not an account of smart-account-create`);
}
console.log(`${leaving.name} leaves, ${joining.name} joins`);

// Keypair 1: 1. Assemble the next signers.
const approvers = [keypair1, keypair2];
const keep = [keypair1.signer.address, keypair2.signer.address];
const published = await fetchCurrentKeyRecord(
  client,
  settings,
  vault,
  current.signers.map((signer) => signer.key),
);
const kept = extractKeptKeyRecipients(published.record, keep).map(
  (recipient) => {
    const signer = current.signers.find(({ key }) => key === recipient.signer);
    if (signer === undefined) {
      throw new Error(`${recipient.signer} is not a current signer`);
    }
    return { ...recipient, permissions: signer.permissions };
  },
);
const added = {
  ...memberToKeyRecipient(joining),
  permissions: ALL_PERMISSIONS,
};
const next = [...kept, added];

// Keypair 1: 2. Encrypt the next key record.
const record = rotateKeyRecord({
  accountId: settings,
  previousRecord: published.record,
  rotator: keypair1,
  recipients: next,
});

// Keypair 1: 3. Upload.
const upload = await prepareKeyRecordUpload({ vault, payer: wallet, record });
await sendUpload(session, upload);

// Keypair 1: 4. Propose the Rotate instructions.
const rotation = await rotateSmartAccountInstructions({
  settings,
  current,
  approvers: approvers.map((approver) => approver.signer),
  rentPayer: keypair1.signer,
  record,
  upload: upload.address,
  predecessor: published.address,
  next: next.map(({ signer, permissions }) => ({ key: signer, permissions })),
  threshold: current.threshold,
});

// Keypair 2: 5. Check the proposal before co-signing.
const onChain = await checkProposedKeyRecord({
  client,
  accountId: settings,
  vault,
  record,
  uploadAddress: upload.address,
});
await checkRotationInstructions({
  client,
  settings,
  record,
  upload: upload.address,
  published: onChain,
  approvers: approvers.map((each) => each.signer.address),
  rentPayer: keypair1.signer.address,
  keep,
  add: [{ key: added.signer, permissions: added.permissions }],
  threshold: current.threshold,
  proposed: rotation,
});
checkMemberEntryDecrypts(record, keypair2);
console.log("Keypair 2 checked the record and the instructions");

// 6. Rotate.
console.log(`rotated: ${await send(rpc, wallet, rotation, { large: true })}`);

// 7. The joining member recovers the new keys.
const after = await fetchSettings(client, settings);
const rotated = await fetchCurrentKeyRecord(
  client,
  settings,
  vault,
  after.signers.map((signer) => signer.key),
);
const recovered = recoverVaultSecrets(rotated.record, joining);
console.log(
  `${joining.name} recovered key record ${rotated.record.epoch}: ${recovered.viewingKeys.length} viewing key(s)`,
);
destroyVaultSecrets(recovered);
console.log(`record:   ${upload.address} (key record ${record.epoch})`);
console.log("signers:");
for (const signer of after.signers) {
  console.log(`  ${signer.key} (permissions ${signer.permissions})`);
}
