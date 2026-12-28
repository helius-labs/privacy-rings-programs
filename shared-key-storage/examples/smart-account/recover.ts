/**
 * Recovers the shared keys of a private Squads smart account as one of its
 * members, and reads the vault's private balance with them.
 *
 * 1. Read: `fetchCurrentKeyRecord` reads the vault's current key record
 *    through its storage pointer. It accepts the record only if it belongs to
 *    this account, names exactly the Squads signers and holds the vault's
 *    registered viewing key.
 * 2. Decrypt: the member decrypts its entry with `recoverVaultSecrets` and
 *    gets the shared viewing key, the nullifier secret and every earlier
 *    viewing key.
 * 3. Use: sync the vault's UTXOs with the recovered viewing keys.
 *
 * Run: pnpm smart-account-recover <settings>
 */
import { SOL_MINT } from "@heliuslabs/spr";
import {
  destroyVaultSecrets,
  fetchCurrentKeyRecord,
  recoverVaultSecrets,
} from "@heliuslabs/shared-key-storage";
import { fetchSettings } from "../helpers/smart-account/account.js";
import { smartAccountAddress } from "../helpers/smart-account/program.js";
import { vaultKeys } from "../helpers/spend.js";
import {
  addressArgument,
  connect,
  membersAmong,
  shieldedWallet,
} from "../common.js";

const settings = addressArgument("smart-account-recover", "settings");

const session = await connect();
const { client } = session;
const vault = await smartAccountAddress(settings);

// 1. Read the current key record.
const signers = (await fetchSettings(client, settings)).signers.map(
  (signer) => signer.key,
);
const published = await fetchCurrentKeyRecord(client, settings, vault, signers);
console.log(
  `record:   ${published.address} (key record ${published.record.epoch})`,
);

// 2. Decrypt the first member's entry.
const [reader] = membersAmong(session, signers).members;
if (reader === undefined) throw new Error("no example member is a signer");
const recovered = recoverVaultSecrets(published.record, reader);
console.log(
  `${reader.name} recovered key record ${published.record.epoch}: ${recovered.viewingKeys.length} viewing key(s)`,
);

// 3. The vault's private balance.
const keys = vaultKeys(
  client,
  vault,
  recovered.sharedSecrets,
  recovered.viewingKeys,
);
try {
  const wallet = await shieldedWallet(client, keys.address, keys.shielded);
  console.log(`vault:    ${vault}`);
  console.log(
    `balance:  ${wallet.balance(SOL_MINT).amount} lamports, read by ${reader.name}`,
  );
} finally {
  keys.shielded.destroy();
  keys.proving.destroy();
  destroyVaultSecrets(recovered);
}
