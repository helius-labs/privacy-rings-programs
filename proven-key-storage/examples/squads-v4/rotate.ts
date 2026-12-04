/**
 * Rotates the key record of a Squads v4 multisig and swaps Carol and Dave.
 * An autonomous multisig changes its members with a config transaction of
 * its own, so two stored transactions execute in one Solana transaction. To
 * add a member and to remove one are the same operation with another member
 * set after it.
 *
 * 1. The joining member registers its viewing key in the user registry, and
 *    Alice pays.
 * 2. Bob, the rotator, recovers the current keys, encrypts the next key
 *    record to the new members and the auditor, proves it, and stores the
 *    publication. Alice stores the member change.
 * 3. Alice, the uploader, writes the review copy to chain, the record bytes
 *    encrypted to the current shared viewing key.
 * 4. Alice and Bob, the approvers, each open the review copy, read both
 *    stored transactions back, check them against the record bytes and the
 *    new members, and vote.
 * 5. Alice reads both proposals from chain, and writes the record bytes to
 *    chain only when each one is approved.
 * 6. Alice executes the member change, then the publication, in one
 *    transaction.
 * 7. Each recipient recovers the keys, and the member that left has no entry.
 * 8. Alice closes the review account.
 *
 * Run: npm run squads-v4-rotate <multisig>
 */

import assert from "node:assert/strict";

import { rotatedKeyRecord } from "@heliuslabs/proven-key-storage";
import { type Address, generateKeyPairSigner } from "@solana/kit";

import {
  type Session,
  addressArgument,
  addresses,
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
import { closeReview, reviewedProposal, sendReview } from "../helpers/review.js";
import {
  memberChangeExecution,
  readMultisig,
  requireApproved,
  storeMemberChange,
  storeVaultTransaction,
  storedInstructions,
  storedMemberChange,
  vaultExecution,
  vote,
} from "../helpers/squads-v4.js";

/** `floor` is the highest epoch the rotator read. Returns the new epoch. */
export async function rotate(session: Session, multisig: Address, floor = 0): Promise<number> {
  const { alice, bob } = session;
  const { vault, wallet, members: current } = await readMultisig(session, multisig);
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
  const published = {
    multisig,
    transactionIndex: await storeVaultTransaction(session, {
      multisig,
      creator: bob,
      instructions: await publication(session, { vault, wallet, members, proposal }),
    }),
  };
  const changed = {
    multisig,
    transactionIndex: await storeMemberChange(session, { multisig, creator: alice, members }),
  };

  try {
    // 3. The joining member has no current shared viewing key and opens
    //    nothing from the copy.
    await sendReview(session, proposal);

    // 4. `members` is the member set each approver agrees to. A record or a
    //    member change for another set refuses the vote.
    for (const approver of [alice, bob]) {
      const proposed = await storedInstructions(session, published);
      const reviewed = await reviewedProposal(session, { vault, approver, proposal, floor });
      await approve(session, {
        vault,
        wallet,
        members,
        proposal: reviewed,
        approvers: [approver],
        proposed,
      });
      assert.deepEqual(
        (await storedMemberChange(session, changed)).sort(),
        addresses(members).sort(),
        "the stored member change leaves other members",
      );
      await vote(session, { ...published, approver });
      await vote(session, { ...changed, approver });
    }

    // 5. The joining member reads the bytes from chain from here on. A
    //    threshold of cancel votes can still stop an approved proposal, and the
    //    joining member then keeps the bytes of a record no vault published.
    await requireApproved(session, [changed, published]);
    await uploadRecord(session, proposal);

    // 6. One transaction carries both executes, the member change first. The
    //    program refuses a record with no entry for a member that can vote
    //    at the publication.
    const executions = [
      await memberChangeExecution(session, { ...changed, executor: alice }),
      await vaultExecution(session, { ...published, executor: alice }),
    ];
    console.log(
      `Alice executed the member change and the publication: ${await session.send(executions)}`,
    );

    // 7. The member that left keeps what it read before, and opens no later
    //    key.
    return await recoverAll(session, { vault, members, floor });
  } finally {
    // 8. The rent of the review account returns to the uploader.
    await closeReview(session, proposal);
  }
}

if (runsDirectly(import.meta.url)) {
  await rotate(await connect(), addressArgument("squads-v4-rotate", "multisig"));
}
