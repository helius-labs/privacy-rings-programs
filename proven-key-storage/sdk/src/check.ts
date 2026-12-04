// Approval and read checks as pure functions over decoded values. The caller
// supplies what it read from chain, so the checks run the same in a wallet, a
// service and a test.
import {
  type AccountMeta,
  type Address,
  type Instruction,
  type ReadonlyUint8Array,
  bytesEqual,
  mergeRoles,
} from "@solana/kit";

import { type KeyRecord, type OldKey, type Stored, type Wallet, refuseUnless } from "./record.js";
import { type Holder, type HolderKey, decryptRecord, destroySecrets } from "./encryption.js";

/** The two public keys of a user registry entry. */
export type Registered = Readonly<
  Record<"viewingPublicKey" | "nullifierPublicKey", ReadonlyUint8Array>
>;

export function registeredHolders(
  registry: ReadonlyMap<Address, Registered>,
  addresses: readonly Address[],
): Holder[] {
  return addresses.map((holder) => {
    const viewingPubkey = registry.get(holder)?.viewingPublicKey;
    refuseUnless(viewingPubkey !== undefined, "ViewingKeyMismatch");
    return { holder, viewingPubkey };
  });
}

/**
 * Approver checks ahead of a signature. `previous` and `registry` come from
 * chain, `record` is the proposed record the publication hash names.
 */
export function checkApproval(input: {
  record: KeyRecord;
  vault: Address;
  holders: readonly Address[];
  registry: ReadonlyMap<Address, Registered>;
  previous: Stored | undefined;
  /** The wallet the approver knows the vault to belong to. */
  wallet: Wallet;
  approver?: HolderKey | undefined;
}): void {
  const { record, vault, holders, registry, previous, wallet, approver } = input;
  // 1. The record lists exactly the supplied holders.
  const listed = new Set(record.entries.map((entry) => entry.holder));
  // 2. Each listed key is the registered one. A holder with no entry fails.
  const registeredKeys = record.entries.every((entry) =>
    matches(registry.get(entry.holder)?.viewingPublicKey, entry.viewingPubkey),
  );
  // 3. The nullifier key matches the registry entry of the vault, if any.
  const registeredVault = registry.get(vault);
  const sameNullifier =
    !registeredVault || matches(registeredVault.nullifierPublicKey, record.nullifierPubkey);
  // 4. Refuse in a fixed order, the caller sees the first failed check.
  refuseUnless(record.vault === vault, "VaultMismatch");
  refuseUnless(sameHolders(listed, record, holders), "HolderSetMismatch");
  refuseUnless(registeredKeys, "ViewingKeyMismatch");
  refuseUnless(sameNullifier, "RegistryMismatch");
  refuseUnless(extendsHistory(record, previous?.record), "HistoryMismatch");
  // 5. A rotation stays under the wallet of the create. An approver of a
  //    Squads wallet refuses a record stored with no member check.
  refuseUnless(!previous || sameWallet(previous.wallet, wallet), "WalletMismatch");
  // 6. An approver with an entry opens the record, and keeps nothing.
  if (approver && listed.has(approver.holder)) destroySecrets(decryptRecord(record, approver));
}

/**
 * Approver. Refuses unless the instructions of a wallet proposal equal
 * `rebuilt` in program, account order and data. A proposed account has each
 * signer and writable role of the rebuilt one, and can have more.
 */
export function checkProposedInstructions(
  input: Readonly<Record<"rebuilt" | "proposed", readonly Instruction[]>>,
): void {
  const { rebuilt, proposed } = input;
  // A stored message merges the roles of an account over the whole message,
  // a proposed role only adds to the rebuilt one.
  const same =
    rebuilt.length === proposed.length &&
    rebuilt.every((instruction, index) => {
      const [expected, found] = [parts(instruction), parts(proposed[index]!)];
      return (
        expected.program === found.program &&
        expected.accounts.length === found.accounts.length &&
        expected.accounts.every((account, at) => covers(found.accounts[at]!, account)) &&
        bytesEqual(expected.data, found.data)
      );
    });
  refuseUnless(same, "ProposalMismatch");
}

/**
 * Reader checks on a fetched record, `decryptRecord` then checks the secrets.
 * `holders` is the wallet members, a record with another holder set refuses.
 */
export function checkRead(input: {
  record: KeyRecord;
  vault: Address;
  registered: Registered | undefined;
  floor: number;
  holders?: readonly Address[] | undefined;
}): void {
  const { record, vault, registered, floor, holders } = input;
  const listed = new Set(record.entries.map((entry) => entry.holder));
  const named =
    matches(registered?.viewingPublicKey, record.sharedViewingPubkey) &&
    matches(registered?.nullifierPublicKey, record.nullifierPubkey);
  refuseUnless(record.vault === vault, "VaultMismatch");
  refuseUnless(!holders || sameHolders(listed, record, holders), "HolderSetMismatch");
  refuseUnless(named, "RegistryMismatch");
  refuseUnless(atFloor(record, floor), "StaleEpoch");
}

/** Checks ahead of a close. A changed registry entry never blocks it. */
export function checkClose(input: { record: KeyRecord; vault: Address; floor: number }): void {
  const { record, vault, floor } = input;
  refuseUnless(record.vault === vault, "VaultMismatch");
  refuseUnless(atFloor(record, floor), "StaleEpoch");
}

/** The same address, with no signer or writable role of `rebuilt` absent. */
const covers = (proposed: AccountMeta, rebuilt: AccountMeta) =>
  proposed.address === rebuilt.address && mergeRoles(proposed.role, rebuilt.role) === proposed.role;

const parts = ({ programAddress, accounts = [], data = new Uint8Array() }: Instruction) => ({
  program: programAddress,
  accounts,
  data,
});

/** `null >= 0` holds, only an integer floor passes. */
function atFloor(record: KeyRecord, floor: number): boolean {
  return Number.isInteger(floor) && record.oldKeys.length >= floor;
}

/** Both sides are duplicate free and hold the same holders. */
function sameHolders(
  listed: ReadonlySet<Address>,
  record: KeyRecord,
  holders: readonly Address[],
): boolean {
  return (
    new Set(holders).size === holders.length &&
    listed.size === record.entries.length &&
    listed.size === holders.length &&
    holders.every((holder) => listed.has(holder))
  );
}

function sameWallet(left: Wallet, right: Wallet): boolean {
  if (left.kind === "none" || right.kind === "none") return left.kind === right.kind;
  return left.kind === right.kind && left.settings === right.settings;
}

/** An absent registry value matches nothing. */
function matches(registered: ReadonlyUint8Array | undefined, listed: ReadonlyUint8Array): boolean {
  return registered !== undefined && bytesEqual(registered, listed);
}

/**
 * A rotation keeps the nullifier key and every earlier old key, adds one for
 * the replaced key, and never returns to an earlier key.
 */
function extendsHistory(record: KeyRecord, previous: KeyRecord | undefined): boolean {
  if (!previous) return record.oldKeys.length === 0;
  const last = record.oldKeys.at(-1);
  return (
    last !== undefined &&
    record.oldKeys.length === previous.oldKeys.length + 1 &&
    bytesEqual(record.nullifierPubkey, previous.nullifierPubkey) &&
    previous.oldKeys.every((oldKey, index) => sameOldKey(oldKey, record.oldKeys[index]!)) &&
    bytesEqual(last.viewingPubkey, previous.sharedViewingPubkey) &&
    bytesEqual(last.ephemeralPubkey, record.ephemeralPubkey) &&
    record.oldKeys.every((oldKey) => !bytesEqual(oldKey.viewingPubkey, record.sharedViewingPubkey))
  );
}

function sameOldKey(left: OldKey, right: OldKey): boolean {
  return (["viewingPubkey", "ephemeralPubkey", "ciphertext"] as const).every((part) =>
    bytesEqual(left[part], right[part]),
  );
}
