/**
 * Recovers the keys of a Swig wallet as each recipient of its
 * current key record.
 *
 * 1. Read the members from the roles of the wallet.
 * 2. Each member and the auditor opens its entry. Each other person of the
 *    cast has no entry.
 *
 * Run: npm run swig-recover <swig>
 */

import { recordAddress } from "@heliuslabs/proven-key-storage";
import type { Address } from "@solana/kit";

import { type Session, addressArgument, connect, recoverAll, runsDirectly } from "../common.js";
import { readSwig } from "../helpers/swig.js";

/** Returns the epoch of the record, the floor of the next read. */
export async function recover(session: Session, swig: Address, floor = 0): Promise<number> {
  // 1. The checked read takes the members. A record with another recipient
  //    set refuses, and a rotation repairs it.
  const { vault, members } = await readSwig(session, swig);
  console.log(`vault ${vault}, record account ${(await recordAddress(vault))[0]}`);

  // 2. A record below `floor` refuses, the defense against an RPC with an
  //    old record. A product stores the returned epoch.
  return recoverAll(session, { vault, members, floor });
}

if (runsDirectly(import.meta.url)) {
  await recover(await connect(), addressArgument("swig-recover", "swig"));
}
