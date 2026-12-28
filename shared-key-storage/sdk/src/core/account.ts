/**
 * What the wallet-agnostic actions read from chain: the vault's registered
 * viewing key and its current key record. The caller wraps the actions in `core/` in the
 * instructions of the wallet program that signs for the vault.
 *
 * `accountId` is the wallet account a key record is bound to (the Squads
 * Settings account), `vault` the address that signs for it and
 * owns the shielded UTXOs, and `signers` the wallet's members.
 */
import type { Address } from "@solana/kit";
import type { SprClient } from "@heliuslabs/spr/client";

import { isCurrentKeyRecord } from "../keyRecord.js";
import { fetchRegisteredViewingPublicKey } from "../registry.js";
import {
  fetchPublishedKeyRecord,
  type KeyRecordPublication,
} from "../record/keyRecordStorage.js";

/** What the user registry and the storage pointer say about the vault's keys. */
export interface VaultRegistry {
  /** The registered shared viewing public key. */
  readonly registeredViewingPublicKey: Uint8Array;
  /** The published key record, if any. */
  readonly publishedKeyRecord: KeyRecordPublication | undefined;
}

/** The registered viewing key and current published record, if registered. */
export async function fetchVaultRegistry(
  client: SprClient,
  vault: Address,
): Promise<VaultRegistry | undefined> {
  const registeredViewingPublicKey = await fetchRegisteredViewingPublicKey(
    client,
    vault,
  );
  if (registeredViewingPublicKey === undefined) return undefined;
  return {
    registeredViewingPublicKey,
    publishedKeyRecord: await fetchPublishedKeyRecord(client, vault),
  };
}

/**
 * The current key record: the one the vault's storage pointer names. It
 * must belong to `accountId`, name exactly the wallet's signers, and hold the
 * registered viewing key; a wallet transaction that changed the signers
 * outside the rotate flow breaks the last two.
 */
export function requireCurrentKeyRecord(
  registry: VaultRegistry,
  accountId: Address,
  signers: readonly Address[],
): KeyRecordPublication {
  const { publishedKeyRecord } = registry;
  if (publishedKeyRecord === undefined) {
    throw new Error(`the vault of ${accountId} has no key record`);
  }
  if (
    !isCurrentKeyRecord(publishedKeyRecord.record, {
      accountId,
      signers,
      registeredViewingPublicKey: registry.registeredViewingPublicKey,
    })
  ) {
    throw new Error(
      `the key record of ${accountId} does not match its signers and registered key`,
    );
  }
  return publishedKeyRecord;
}

/**
 * The current key record of a registered vault. It must be bound to
 * `accountId`, name exactly `signers` and hold the registered viewing key.
 */
export async function fetchCurrentKeyRecord(
  client: SprClient,
  accountId: Address,
  vault: Address,
  signers: readonly Address[],
): Promise<KeyRecordPublication> {
  const vaultRegistry = await fetchVaultRegistry(client, vault);
  if (vaultRegistry === undefined) {
    throw new Error(`the vault of ${accountId} is not registered`);
  }
  return requireCurrentKeyRecord(vaultRegistry, accountId, signers);
}
