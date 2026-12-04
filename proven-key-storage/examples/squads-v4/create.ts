/**
 * Creates a Squads v4 multisig of Alice, Bob and Carol with a threshold of
 * two, and publishes its first key record through a stored proposal.
 *
 * 1. Each recipient registers its viewing key in the user registry, and
 *    Alice pays.
 * 2. Alice creates the multisig and funds its vault.
 * 3. Alice, the creator, encrypts key record 0 to the members and the
 *    auditor, proves it, and stores the publication as a vault transaction.
 *    The stored instructions hold the hash of the record and no record byte.
 * 4. Alice, the uploader, writes the review copy to chain. A vault with no
 *    record has no shared viewing key, and the copy is the plain record.
 * 5. Alice and Bob, the approvers, each read the review copy and the stored
 *    instructions, check the instructions against the record bytes, and vote.
 * 6. Alice reads the proposal from chain, and writes the record bytes to
 *    chain only when it is approved.
 * 7. Carol executes the approved transaction. The vault registers its keys
 *    and publishes the record.
 * 8. Each recipient recovers the keys.
 * 9. Alice closes the review account.
 *
 * Run: npm run squads-v4-create
 */

import { createKeyRecord } from "@heliuslabs/proven-key-storage";
import { type Address, generateKeyPairSigner } from "@solana/kit";

import {
  type Session,
  approve,
  connect,
  ensureRegistered,
  fundVault,
  publication,
  recipients,
  recordHolders,
  recoverAll,
  runsDirectly,
  uploadRecord,
} from "../common.js";
import { closeReview, reviewedProposal, sendReview } from "../helpers/review.js";
import {
  createMultisig,
  readMultisig,
  requireApproved,
  storeVaultTransaction,
  storedInstructions,
  vaultExecution,
  vote,
} from "../helpers/squads-v4.js";

/** Returns the address of the multisig, the argument of each other script. */
export async function create(session: Session): Promise<Address> {
  const { alice, bob, carol } = session;
  const members = [alice, bob, carol];

  // 1. The package encrypts to the registered viewing key of each recipient.
  for (const person of recipients(session, members)) await ensureRegistered(session, person);

  // 2. The vault pays the rent of its registry entry and of its record.
  const multisig = await createMultisig(session, members);
  const { vault, wallet } = await readMultisig(session, multisig);
  await fundVault(session, vault);

  // 3. The creator learns each secret of the record.
  const proposal = await createKeyRecord(session, {
    vault,
    holders: recordHolders(session, members),
    uploader: alice.signer,
    upload: await generateKeyPairSigner(),
  });
  console.log("Alice encrypted and proved key record 0, nothing is on chain");
  const stored = {
    multisig,
    transactionIndex: await storeVaultTransaction(session, {
      multisig,
      creator: alice,
      instructions: await publication(session, { vault, wallet, members, proposal }),
    }),
  };

  try {
    // 4. Each proposed holder can read a plain copy. The secrets of a new
    //    vault are new, and they protect nothing ahead of the publication.
    await sendReview(session, proposal);

    // 5. An approver trusts the chain for what it votes on, and the record
    //    bytes for what the hash in it means. A difference refuses the vote.
    for (const approver of [alice, bob]) {
      const proposed = await storedInstructions(session, stored);
      const reviewed = await reviewedProposal(session, { vault, approver, proposal });
      await approve(session, {
        vault,
        wallet,
        members,
        proposal: reviewed,
        approvers: [approver],
        proposed,
      });
      await vote(session, { ...stored, approver });
    }

    // 6. The program refuses an upload with other bytes than the approved
    //    transaction names.
    await requireApproved(session, [stored]);
    await uploadRecord(session, proposal);

    // 7. Each member with the execute permission can send the execute. The
    //    session sets the compute unit limit a publication needs.
    const execution = await vaultExecution(session, { ...stored, executor: carol });
    console.log(`Carol executed, key record 0 is published: ${await session.send([execution])}`);

    // 8. Each recipient opens its entry with its own viewing key.
    await recoverAll(session, { vault, members });
    return multisig;
  } finally {
    // 9. The rent of the review account returns to the uploader.
    await closeReview(session, proposal);
  }
}

if (runsDirectly(import.meta.url)) {
  const multisig = await create(await connect());
  console.log(`next: npm run squads-v4-rotate ${multisig}`);
}
