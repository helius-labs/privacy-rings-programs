/**
 * Closes the key record of a Squads smart account. A close is permanent, the
 * program refuses each later record of the vault.
 *
 * 1. Each recipient recovers the keys a last time. A close removes the only
 *    copy of the nullifier secret on chain.
 * 2. Alice and Bob sign one transaction, and the vault closes its record.
 * 3. A read of the record refuses.
 *
 * Run: npm run smart-account-close <settings>
 */

import assert from "node:assert/strict";

import { closeKeyRecordInstructions, fetchCurrentKeyRecord } from "@heliuslabs/proven-key-storage";
import type { Address } from "@solana/kit";

import { type Session, addressArgument, connect, recoverAll, runsDirectly } from "../common.js";
import { executeAsVault, readSmartAccount } from "../helpers/smart-account.js";

/** `floor` is the highest epoch the caller read. */
export async function close(session: Session, settings: Address, floor = 0): Promise<void> {
  const { alice, bob } = session;
  const { vault, members } = await readSmartAccount(session, settings);

  // 1. A product keeps the nullifier secret before a close.
  const epoch = await recoverAll(session, { vault, members, floor });

  // 2. The close names the epoch read here. A rotation after the approval
  //    voids it.
  const instructions = await closeKeyRecordInstructions(session, { vault, floor: epoch });
  const execution = await executeAsVault(session, {
    settings,
    approvers: [alice, bob],
    instructions,
  });
  console.log(`closed the key record: ${await session.send(execution)}`);

  // 3. The record account stays closed.
  await assert.rejects(fetchCurrentKeyRecord(session, { vault, floor: epoch }), {
    code: "RecordClosed",
  });
  console.log("the record is closed, no person recovers the keys from chain");
}

if (runsDirectly(import.meta.url)) {
  await close(await connect(), addressArgument("smart-account-close", "settings"));
}
