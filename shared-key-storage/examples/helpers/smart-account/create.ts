/** The Squads side of Create: the next account's addresses and its instruction. */
import type { Address, Instruction, TransactionSigner } from "@solana/kit";
import type { SprClient } from "@heliuslabs/spr/client";

import {
  createSmartAccountInstruction,
  decodeProgramConfig,
  programConfigAddress,
  settingsAddress,
  smartAccountAddress,
} from "./program.js";
import { accountData } from "../account.js";
import { sortedSigners, type NewSigner } from "./account.js";

/** The account Squads creates next, and where its fees go. */
export interface NextSmartAccount {
  /** The Settings address; it is the key record's `account_id`. */
  readonly settings: Address;
  readonly vault: Address;
  readonly treasury: Address;
}

/**
 * The addresses of the next Squads smart account. The Settings address comes
 * from the Squads account counter, so another account created in between
 * makes the create instruction fail; build again then.
 */
export async function nextSmartAccount(
  client: SprClient,
): Promise<NextSmartAccount> {
  const configData = await accountData(client, await programConfigAddress());
  if (configData === undefined)
    throw new Error("the Squads ProgramConfig account is missing");
  const config = decodeProgramConfig(configData);
  const settings = await settingsAddress(config.smartAccountIndex + 1n);
  return {
    settings,
    vault: await smartAccountAddress(settings),
    treasury: config.treasury,
  };
}

/** Squads `createSmartAccount` for `account`; the creator signs it. */
export function smartAccountCreateInstruction(
  input: Readonly<{
    creator: TransactionSigner;
    account: NextSmartAccount;
    signers: readonly NewSigner[];
    threshold: number;
  }>,
): Promise<Instruction> {
  return createSmartAccountInstruction({
    creator: input.creator,
    treasury: input.account.treasury,
    settings: input.account.settings,
    signers: sortedSigners(
      input.signers.map(({ signer, permissions }) => ({
        key: signer,
        permissions,
      })),
    ),
    threshold: input.threshold,
  });
}
