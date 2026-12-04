/**
 * Spends from the shielded balance of a Swig wallet with the keys of its
 * key record. Devnet only, with a Helius URL in `SOLANA_RPC_URL`.
 *
 * 1. Bob recovers the keys from the current record.
 * 2. Alice deposits to the shielded address of the vault, and Bob syncs the
 *    notes of the vault with the recovered viewing keys.
 * 3. Bob builds and proves a pool `transact` that pays a new shielded
 *    recipient. Bob signs alone with his member role,
 *    and the vault runs the `transact`.
 * 4. The recipient and the vault see the new balances.
 *
 * Run: npm run swig-spend <swig>
 */

import type { Address } from "@solana/kit";

import { type Session, addressArgument, connect, runsDirectly } from "../common.js";
import { readSwig, signAsVault } from "../helpers/swig.js";
import { spendFromVault } from "../helpers/spend.js";

/** `floor` is the highest epoch Bob read. Returns the epoch of the record. */
export async function spend(session: Session, swig: Address, floor = 0): Promise<number> {
  const { bob } = session;
  const { vault, members } = await readSwig(session, swig);
  // Steps 1 to 4 are the same for each wallet. The wallet call is the one
  // difference, who signs for the vault to run the `transact`.
  return spendFromVault(session, {
    vault,
    members,
    floor,
    wrap: (transact) => signAsVault(session, { swig, authority: bob, instructions: [transact] }),
  });
}

if (runsDirectly(import.meta.url)) {
  const session = await connect({ spend: true });
  await spend(session, addressArgument("swig-spend", "swig"));
}
