/**
 * Recovers the keys of a Squads smart account as each recipient of its
 * current key record.
 *
 * 1. Read the members from the smart account.
 * 2. Each member and the auditor opens its entry. Each other person of the
 *    cast has no entry.
 *
 * Run: npm run smart-account-recover <settings>
 */

import { recordAddress } from "@heliuslabs/proven-key-storage";
import type { Address } from "@solana/kit";

import { type Session, addressArgument, connect, recoverAll, runsDirectly } from "../common.js";
import { readSmartAccount } from "../helpers/smart-account.js";

/** Returns the epoch of the record, the floor of the next read. */
export async function recover(session: Session, settings: Address, floor = 0): Promise<number> {
  // 1. The checked read takes the members. A record with another recipient
  //    set refuses, and a rotation repairs it.
  const { vault, members } = await readSmartAccount(session, settings);
  console.log(`vault ${vault}, record account ${(await recordAddress(vault))[0]}`);

  // 2. A record below `floor` refuses, the defense against an RPC with an
  //    old record. A product stores the returned epoch.
  return recoverAll(session, { vault, members, floor });
}

if (runsDirectly(import.meta.url)) {
  await recover(await connect(), addressArgument("smart-account-recover", "settings"));
}
