/**
 * What the Squads smart-account actions share: the Settings account, the
 * current key record named by the vault's storage pointer, the approvers'
 * sync consensus. The
 * vault (Squads smart account at index 0) owns the shielded UTXOs; Squads
 * signs for it in `executeTransactionSyncV2`.
 */
import type { Address, TransactionSigner } from "@solana/kit";
import type { SprClient } from "@heliuslabs/spr/client";

import {
  compareAddresses,
  fetchCurrentKeyRecord as fetchCurrentVaultRecord,
  type KeyRecipient,
  type KeyRecordPublication,
} from "@heliuslabs/shared-key-storage";
import {
  checkSynchronousConsensus,
  decodeSettings,
  smartAccountAddress,
  type Settings,
  type SmartAccountSigner,
} from "./program.js";
import { accountData } from "../account.js";

/** A signer to add: its Squads permissions and its viewing public key. */
export interface NewSigner extends KeyRecipient {
  readonly permissions: number;
}

export async function fetchSettings(
  client: SprClient,
  settings: Address,
): Promise<Settings> {
  const data = await accountData(client, settings);
  if (data === undefined)
    throw new Error(`Squads Settings ${settings} does not exist`);
  return decodeSettings(data);
}

/**
 * The current key record of a registered vault, read with the Squads
 * signers in one place so both come from the same reads.
 */
export async function fetchCurrentKeyRecord(
  client: SprClient,
  settings: Address,
  decoded: Settings,
): Promise<KeyRecordPublication> {
  return fetchCurrentVaultRecord(
    client,
    settings,
    await smartAccountAddress(settings),
    decoded.signers.map((signer) => signer.key),
  );
}

/** `signers` as Squads stores them: key and permissions, sorted by key. */
export function sortedSigners(
  signers: readonly SmartAccountSigner[],
): SmartAccountSigner[] {
  return signers
    .map(({ key, permissions }) => ({ key, permissions }))
    .sort((a, b) => compareAddresses(a.key, b.key));
}

export async function checkApprovers(
  client: SprClient,
  settings: Address,
  approvers: readonly TransactionSigner[],
): Promise<Settings> {
  const decoded = await fetchSettings(client, settings);
  checkSynchronousConsensus(
    decoded,
    approvers.map((approver) => approver.address),
  );
  return decoded;
}
