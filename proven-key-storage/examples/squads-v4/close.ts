/**
 * Closes the key record of a Squads v4 multisig through a stored proposal. A
 * close is permanent, the program refuses each later record of the vault.
 *
 * 1. Each recipient recovers the keys a last time. A close removes the only
 *    copy of the nullifier secret on chain.
 * 2. Alice stores the close as a vault transaction.
 * 3. Alice and Bob, the approvers, each read the stored instructions back,
 *    compare them with the close they build, and vote.
 * 4. Alice executes the approved transaction, and the vault closes its
 *    record.
 * 5. A read of the record refuses.
 *
 * Run: npm run squads-v4-close <multisig>
 */

import assert from "node:assert/strict";

import {
  checkProposedInstructions,
  closeKeyRecordInstructions,
  fetchCurrentKeyRecord,
} from "@heliuslabs/proven-key-storage";
import type { Address } from "@solana/kit";

import { type Session, addressArgument, connect, recoverAll, runsDirectly } from "../common.js";
import {
  readMultisig,
  storeVaultTransaction,
  storedInstructions,
  vaultExecution,
  vote,
} from "../helpers/squads-v4.js";

/** `floor` is the highest epoch the caller read. */
export async function close(session: Session, multisig: Address, floor = 0): Promise<void> {
  const { alice, bob } = session;
  const { vault, members } = await readMultisig(session, multisig);

  // 1. A product keeps the nullifier secret before a close.
  const epoch = await recoverAll(session, { vault, members, floor });

  // 2. The close names the epoch read here. A rotation after the approval
  //    voids it.
  const closing = { vault, floor: epoch };
  const stored = {
    multisig,
    transactionIndex: await storeVaultTransaction(session, {
      multisig,
      creator: alice,
      instructions: await closeKeyRecordInstructions(session, closing),
    }),
  };

  // 3. An approved transaction stays executable, so each approver votes only
  //    for the close of the epoch it read.
  for (const approver of [alice, bob]) {
    checkProposedInstructions({
      rebuilt: await closeKeyRecordInstructions(session, closing),
      proposed: await storedInstructions(session, stored),
    });
    await vote(session, { ...stored, approver });
  }

  // 4. The program closes only a record at the approved epoch.
  const execution = await vaultExecution(session, { ...stored, executor: alice });
  console.log(`Alice executed, the key record is closed: ${await session.send([execution])}`);

  // 5. The record account stays closed.
  await assert.rejects(fetchCurrentKeyRecord(session, closing), { code: "RecordClosed" });
  console.log("the record is closed, no person recovers the keys from chain");
}

if (runsDirectly(import.meta.url)) {
  await close(await connect(), addressArgument("squads-v4-close", "multisig"));
}
