/**
 * Wallet glue of a Squads smart account, through `@sqds/smart-account-core`.
 * The members are its signers, and the vault is its first derived vault. The
 * approvers sign one synchronous transaction with no stored proposal, so one
 * transaction carries the vault call and the change of the signer set.
 * A time lock fails each execution, and a controlled account fails the
 * membership change.
 */

import {
  type Address,
  type Instruction,
  assertAccountExists,
  fetchEncodedAccount,
} from "@solana/kit";
import {
  type Permission,
  SmartAccountError,
  buildCreateAccount,
  buildSetSigners,
  buildVaultTransaction,
  deriveProgramConfig,
  deriveVault,
  fetchAccount,
  resolveCreatedAccount,
} from "@sqds/smart-account-core";

import { type Member, type Session, addresses, membersAmong } from "../common.js";

/** A smart account derives many vaults, the examples use the first. */
const VAULT_INDEX = 0;
export const THRESHOLD = 2;
const EVERY_PERMISSION: readonly Permission[] = ["initiate", "vote", "execute"];
const sameSet = (left: readonly Address[], right: readonly Address[]) =>
  left.length === right.length && left.every((key) => right.includes(key));

/** The vault, the members and the wallet kind of the smart account `settings`. */
export async function readSmartAccount(session: Session, settings: Address) {
  const account = await fetchAccount(session.rpc, settings);
  const signers = account.signers.map((signer) => signer.key);
  return {
    wallet: { kind: "squadsSmartAccount", settings } as const,
    vault: await deriveVault(settings, VAULT_INDEX),
    members: membersAmong(session, signers),
  };
}

/**
 * Creates a smart account of `members`, each with every permission. Other
 * clients create accounts too, so the address is known only after the send.
 */
export async function createSmartAccount(
  session: Session,
  members: readonly Member[],
): Promise<Address> {
  const config = await fetchEncodedAccount(session.rpc, await deriveProgramConfig());
  assertAccountExists(config);
  const { instruction, candidates } = await buildCreateAccount({
    programConfig: { data: config.data },
    creator: session.alice.signer,
    signers: addresses(members).map((key) => ({ key, permissions: EVERY_PERMISSION })),
    threshold: THRESHOLD,
  });
  const signature = await session.send([instruction]);
  // A cluster names the candidate the transaction funded.
  const settings = session.history
    ? await resolveCreatedAccount(session.history, signature, candidates)
    : await accountOfMembers(session, candidates, members);
  if (!settings) throw new Error(`${signature} created no smart account of the members`);
  console.log(`created the smart account ${settings}: ${signature}`);
  return settings;
}

/**
 * The first candidate with exactly `members` as signers, each with every
 * permission, the threshold, no time lock and no settings authority. A chain
 * with no transaction read does not show the transaction that created it.
 */
async function accountOfMembers(
  session: Session,
  candidates: readonly Address[],
  members: readonly Member[],
): Promise<Address | undefined> {
  for (const settings of candidates) {
    const account = await fetchAccount(session.rpc, settings).catch((error: unknown) => {
      if (error instanceof SmartAccountError && error.code === "ACCOUNT_NOT_FOUND")
        return undefined;
      throw error;
    });
    const configured =
      account?.threshold === THRESHOLD &&
      account.timeLock === 0 &&
      account.settingsAuthority === null &&
      account.signers.every(({ permissions }) =>
        EVERY_PERMISSION.every((permission) => permissions.includes(permission)),
      );
    const keys = account?.signers.map((signer) => signer.key);
    if (keys && configured && sameSet(keys, addresses(members))) return settings;
  }
  return undefined;
}

/**
 * The instructions of one transaction. With `members` the signer set changes
 * to them first, then the vault runs `instructions`, and the `approvers`
 * sign. The storage program reads the signers when the vault publishes.
 */
export async function executeAsVault(
  session: Session,
  input: Readonly<{
    settings: Address;
    approvers: readonly Member[];
    instructions: readonly Instruction[];
    members?: readonly Member[];
  }>,
): Promise<Instruction[]> {
  const account = await fetchAccount(session.rpc, input.settings);
  const signers = input.approvers.map(({ signer }) => signer);
  const execution = await buildVaultTransaction({
    account,
    vaultIndex: VAULT_INDEX,
    signers,
    instructions: input.instructions,
  });
  const current = new Map(account.signers.map((signer) => [signer.key, signer.permissions]));
  const next = input.members && addresses(input.members);
  if (!next || sameSet(next, [...current.keys()])) return [execution];
  // A kept signer keeps its permissions, and the threshold stays.
  const change = buildSetSigners({
    account,
    signers,
    rentPayer: session.alice.signer,
    newSigners: next.map((key) => ({ key, permissions: current.get(key) ?? EVERY_PERMISSION })),
    newThreshold: account.threshold,
  });
  return [change, execution];
}
