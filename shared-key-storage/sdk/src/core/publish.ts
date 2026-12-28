/**
 * The instructions a vault signs to publish a key record, for any wallet.
 * They depend only on the input, so an approver can build them again and
 * compare them with what it is asked to sign. The caller wraps them in the
 * instruction of the wallet program that signs for the vault. To remove the
 * record, use `removeRecordInstructions`.
 */
import type { Address, Instruction } from "@solana/kit";
import { bytes33 } from "@heliuslabs/spr/keypair";

import { encodeKeyRecord, type KeyRecord } from "../keyRecord.js";
import { registerKeysInstruction, updateKeysInstruction } from "../registry.js";
import { publishRecordInstructions } from "../record/storage.js";

/**
 * Create: user registry `register` of the record's public keys, then the
 * first publication of the record uploaded at `uploadAddress`, which creates
 * the vault's storage pointer. The vault pays the rent of its registry record
 * and pointer, so it needs SOL. `register` fails once the vault is registered.
 */
export async function createKeyRecordInstructions(
  input: Readonly<{
    vault: Address;
    record: KeyRecord;
    /** The Record account holding `record`, frozen under the vault. */
    uploadAddress: Address;
  }>,
): Promise<Instruction[]> {
  const { vault, record, uploadAddress } = input;
  if (record.epoch !== 0n) {
    throw new Error(`the first key record is record 0, not ${record.epoch}`);
  }
  return [
    await registerKeysInstruction(vault, record),
    ...(await publishRecordInstructions({
      owner: vault,
      uploadAddress,
      predecessorAddress: undefined,
      recordBytes: encodeKeyRecord(record),
    })),
  ];
}

/**
 * Update: user registry `update_keys` to the record's shared viewing key,
 * then the publication of the record uploaded at `uploadAddress`, which
 * rewrites the pointer and closes `predecessorAddress`. A change of the
 * wallet's signers belongs in the same transaction.
 */
export async function updateKeyRecordInstructions(
  input: Readonly<{
    vault: Address;
    record: KeyRecord;
    /** The Record account holding `record`, frozen under the vault. */
    uploadAddress: Address;
    /** The Record account of the key record this one replaces. */
    predecessorAddress: Address;
  }>,
): Promise<Instruction[]> {
  const { vault, record, uploadAddress, predecessorAddress } = input;
  return [
    await updateKeysInstruction(vault, bytes33(record.sharedViewingPublicKey)),
    ...(await publishRecordInstructions({
      owner: vault,
      uploadAddress,
      predecessorAddress,
      recordBytes: encodeKeyRecord(record),
    })),
  ];
}
