/**
 * Creates a Swig wallet of Alice, Bob and Carol, and publishes its first key
 * record. Alice holds the root role, the one role with the right to publish
 * and to change members. Bob and Carol hold member roles. The storage program
 * has no member check for a Swig wallet.
 *
 * 1. Each recipient registers its viewing key in the user registry, and
 *    Alice pays.
 * 2. Alice creates the Swig wallet and funds its vault.
 * 3. Alice, the creator, encrypts key record 0 to the members and the
 *    auditor, and proves it. Nothing reaches the chain.
 * 4. Alice, the uploader, writes the review copy to chain. A vault with no
 *    record has no shared viewing key, and the copy is the plain record.
 * 5. Alice, the approver, reads the review copy, and checks the record bytes
 *    and the proposed instructions.
 * 6. Alice signs one transaction, and nothing is sent. In it the vault
 *    registers its keys and publishes the record.
 * 7. Alice writes the record bytes to chain.
 * 8. Alice sends the signed transaction.
 * 9. Each recipient recovers the keys.
 * 10. Alice closes the review account.
 *
 * Run: npm run swig-create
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
import { createSwig, signAsVault, readSwig } from "../helpers/swig.js";
import { closeReview, reviewedProposal, sendReview } from "../helpers/review.js";

/** Returns the address of the Swig wallet, the argument of each other script. */
export async function create(session: Session): Promise<Address> {
  const { alice, bob, carol } = session;
  const members = [alice, bob, carol];
  const approvers = [alice];

  // 1. The package encrypts to the registered viewing key of each recipient.
  for (const person of recipients(session, members)) await ensureRegistered(session, person);

  // 2. The vault pays the rent of its registry entry and of its record.
  const swig = await createSwig(session, members);
  const { vault, wallet } = await readSwig(session, swig);
  await fundVault(session, vault);

  // 3. The creator learns each secret of the record.
  const proposal = await createKeyRecord(session, {
    vault,
    holders: recordHolders(session, members),
    uploader: alice.signer,
    upload: await generateKeyPairSigner(),
  });
  console.log("Alice encrypted and proved key record 0, nothing is on chain");
  const proposed = await publication(session, { vault, wallet, members, proposal });

  try {
    // 4. Each proposed holder can read a plain copy. The secrets of a new
    //    vault are new, and they protect nothing ahead of the publication.
    await sendReview(session, proposal);

    // 5. A record with another recipient set, key or history refuses here,
    //    ahead of a signature and of the upload.
    for (const approver of approvers) {
      const reviewed = await reviewedProposal(session, { vault, approver, proposal });
      await approve(session, {
        vault,
        wallet,
        members,
        proposal: reviewed,
        approvers: [approver],
        proposed,
      });
    }

    // 6. The approver signs the one transaction of the publication, and nothing
    //    is sent.
    const execution = await signAsVault(session, {
      swig,
      authority: alice,
      instructions: proposed,
    });
    const publish = await session.sign(execution);

    // 7. Each signature is in. The program refuses an upload with other bytes
    //    than the publication names. A product with a slow upload signs over a
    //    durable nonce.
    await uploadRecord(session, proposal);

    // 8. The program verifies the proof and the registered key of each entry.
    console.log(`published key record 0: ${await publish()}`);

    // 9. Each recipient opens its entry with its own viewing key.
    await recoverAll(session, { vault, members });
    return swig;
  } finally {
    // 10. The rent of the review account returns to the uploader.
    await closeReview(session, proposal);
  }
}

if (runsDirectly(import.meta.url)) {
  const swig = await create(await connect());
  console.log(`next: npm run swig-rotate ${swig}`);
}
