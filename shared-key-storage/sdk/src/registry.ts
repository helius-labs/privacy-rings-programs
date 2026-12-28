/**
 * The SPP user registry: a vault registers its shared viewing and nullifier
 * public keys there, and a rotation replaces the viewing key.
 */
import { AccountRole, type Address, type Instruction } from "@solana/kit";
import type { SprClient } from "@heliuslabs/spr/client";
import { getUserRecordAddress } from "@heliuslabs/spr/addresses";
import { getRegisterInstructionAsync } from "@heliuslabs/spr/instructions";
import { USER_REGISTRY_PROGRAM_ID } from "@heliuslabs/spr/interface";
import { bytes33, type Bytes33 } from "@heliuslabs/spr/keypair";
import { fetchUserRecord } from "@heliuslabs/spr/wallet";
import { ByteWriter } from "./bytes.js";
import type { KeyRecord } from "./keyRecord.js";

const UPDATE_KEYS_DISCRIMINATOR = 2;

/** The viewing public key `owner` registered, if it is registered. */
export async function fetchRegisteredViewingPublicKey(
  client: SprClient,
  owner: Address,
): Promise<Bytes33 | undefined> {
  const userRecord = await fetchUserRecord({ rpc: client, owner });
  return userRecord?.viewingPublicKey;
}

/**
 * Registry `register` of `owner` with the record's public keys. `owner`
 * owns and pays for the registry record. It fails on chain once `owner` is
 * registered.
 */
export function registerKeysInstruction(
  owner: Address,
  record: KeyRecord,
): Promise<Instruction> {
  return getRegisterInstructionAsync({
    owner,
    payer: owner,
    nullifierPublicKey: record.nullifierPublicKey,
    viewingPublicKey: bytes33(record.sharedViewingPublicKey),
  });
}

/**
 * Registry `update_keys`: replaces the viewing key of `owner`'s record and
 * fails on chain when `owner` has no record.
 */
export async function updateKeysInstruction(
  owner: Address,
  viewingPublicKey: Bytes33,
): Promise<Instruction> {
  return {
    programAddress: USER_REGISTRY_PROGRAM_ID,
    accounts: [
      {
        address: await getUserRecordAddress(owner),
        role: AccountRole.WRITABLE,
      },
      { address: owner, role: AccountRole.READONLY_SIGNER },
    ],
    data: new ByteWriter()
      .u8(UPDATE_KEYS_DISCRIMINATOR)
      .bytes(viewingPublicKey)
      .finish(),
  };
}
