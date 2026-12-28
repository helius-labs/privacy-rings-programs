/**
 * Removes the key record of a private Squads smart account.
 *
 * 1. One transaction, co-signed by Keypair 1 and Keypair 2: `executeTransactionSyncV2`
 *    has the vault close its current record and its pointer with the Record
 *    program's `CloseAccount` (`removeRecordInstructions`). The rent of both
 *    goes to the vault.
 * 2. The vault has no published record any more.
 *
 * The vault stays in the user registry with its last viewing key, so anyone
 * who kept the keys can still read its balance. A member that did not keep
 * them cannot recover them any more.
 *
 * Run: pnpm smart-account-close <settings>
 */
import {
  fetchPublishedKeyRecord,
  removeRecordInstructions,
  storagePointerAddress,
} from "@heliuslabs/shared-key-storage";
import {
  executeTransactionSyncV2Instruction,
  smartAccountAddress,
} from "../helpers/smart-account/program.js";
import { addressArgument, balance, connect, send } from "../common.js";

const settings = addressArgument("smart-account-close", "settings");

const session = await connect();
const { client, rpc, wallet, keypair1, keypair2 } = session;
const vault = await smartAccountAddress(settings);
const current = await fetchPublishedKeyRecord(client, vault);
if (current === undefined) throw new Error(`${settings} has no key record`);
console.log(
  `record:   ${current.address} (key record ${current.record.epoch})`,
);
console.log(`pointer:  ${await storagePointerAddress(vault)}`);

// 1. Close, approved by Keypair 1 and Keypair 2.
const before = await balance(rpc, vault);
const close = await executeTransactionSyncV2Instruction({
  settings,
  approvers: [keypair1.signer, keypair2.signer],
  inner: await removeRecordInstructions({
    owner: vault,
    currentRecordAddress: current.address,
  }),
});
console.log(`closed:   ${await send(rpc, wallet, [close])}`);

// 2. Nothing is published any more.
if ((await fetchPublishedKeyRecord(client, vault)) !== undefined) {
  throw new Error("the vault still has a key record");
}
console.log("the vault has no key record; its members cannot recover the keys");
console.log(
  `rent:     ${(await balance(rpc, vault)) - before} lamports returned to the vault ${vault}`,
);
