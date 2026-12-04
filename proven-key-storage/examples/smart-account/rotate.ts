/**
 * Rotates the key record of a Squads smart account and swaps Carol and Dave
 * in the same transaction. Carol leaves and Dave joins, or the reverse. To
 * add a member, to remove one and to rotate with the same members are the
 * same operation with another member set after it.
 *
 * 1. The joining member registers its viewing key in the user registry, and
 *    Alice pays.
 * 2. Bob, the rotator, recovers the current keys, encrypts the next key
 *    record to the new members and the auditor, and proves it. Nothing
 *    reaches the chain.
 * 3. Alice, the uploader, writes the review copy to chain, the record bytes
 *    encrypted to the current shared viewing key.
 * 4. Alice and Bob, the approvers, each open the review copy, and check the
 *    record bytes and the proposed instructions.
 * 5. Alice and Bob sign one transaction, and nothing is sent. In it the
 *    smart account changes its signers, then the vault publishes the record.
 * 6. Alice writes the record bytes to chain.
 * 7. Alice sends the signed transaction.
 * 8. Each recipient recovers the keys, and the member that left has no entry.
 * 9. Alice closes the review account.
 *
 * Run: npm run smart-account-rotate <settings>
 */

import { rotatedKeyRecord } from "@heliuslabs/proven-key-storage";
import { type Address, generateKeyPairSigner } from "@solana/kit";

import {
  type Session,
  addressArgument,
  approve,
  connect,
  ensureRegistered,
  holderKey,
  publication,
  recordHolders,
  recoverAll,
  runsDirectly,
  swap,
  uploadRecord,
} from "../common.js";
import { executeAsVault, readSmartAccount } from "../helpers/smart-account.js";
import { closeReview, reviewedProposal, sendReview } from "../helpers/review.js";

/** `floor` is the highest epoch the rotator read. Returns the new epoch. */
export async function rotate(session: Session, settings: Address, floor = 0): Promise<number> {
  const { alice, bob } = session;
  const approvers = [alice, bob];
  const { vault, wallet, members: current } = await readSmartAccount(session, settings);
  const { joining, members } = swap(session, current);

  // 1. The package encrypts to the registered viewing key of each recipient.
  await ensureRegistered(session, joining);

  // 2. The package opens the current record with the key of the rotator and
  //    destroys the recovered keys before it returns.
  const proposal = await rotatedKeyRecord(session, {
    vault,
    holders: recordHolders(session, members),
    rotator: holderKey(bob),
    floor,
    uploader: alice.signer,
    upload: await generateKeyPairSigner(),
  });
  console.log("Bob encrypted and proved the next key record, nothing is on chain");
  const proposed = await publication(session, { vault, wallet, members, proposal });

  try {
    // 3. The joining member has no current shared viewing key and opens
    //    nothing from the copy.
    await sendReview(session, proposal);

    // 4. `members` is the signer set each approver agrees to. A record for
    //    another set refuses here, ahead of a signature and of the upload.
    for (const approver of approvers) {
      const reviewed = await reviewedProposal(session, { vault, approver, proposal, floor });
      await approve(session, {
        vault,
        wallet,
        members,
        proposal: reviewed,
        approvers: [approver],
        proposed,
      });
    }

    // 5. One transaction carries both, the signer change first. Each approver
    //    signs it, and nothing is sent.
    const execution = await executeAsVault(session, {
      settings,
      approvers,
      instructions: proposed,
      members,
    });
    const publish = await session.sign(execution);

    // 6. Each signature is in. The joining member reads the bytes from chain
    //    from here on. A product with a slow upload signs over a durable nonce.
    await uploadRecord(session, proposal);

    // 7. The program refuses a record with no entry for a signer that can
    //    vote at the publication.
    console.log(`published the next key record: ${await publish()}`);

    // 8. The member that left keeps what it read before, and opens no later
    //    key.
    return await recoverAll(session, { vault, members, floor });
  } finally {
    // 9. The rent of the review account returns to the uploader.
    await closeReview(session, proposal);
  }
}

if (runsDirectly(import.meta.url)) {
  await rotate(await connect(), addressArgument("smart-account-rotate", "settings"));
}
