/**
 * Spends from a private Squads smart account with the shared keys.
 *
 * 1. Recover: Keypair 2 decrypts its entry of the current key record and keeps the
 *    keys to spend with.
 * 2. Deposit 0.01 SOL into the vault's shielded address and sync the vault's
 *    UTXOs with the recovered viewing keys.
 * 3. Spend: Keypair 2 builds and proves an SPP `transact` that pays a shielded
 *    recipient. Keypair 1 and Keypair 2 co-sign `executeTransactionSyncV2`, and Squads
 *    signs the `transact` as the vault.
 *
 * Run: pnpm smart-account-spend <settings>
 */
import { SOL_MINT } from "@heliuslabs/spr";
import { ShieldedKeypair } from "@heliuslabs/spr/keypair";
import { LocalShieldedKeys } from "@heliuslabs/spr/transaction";
import { smartAccountAddress } from "../helpers/smart-account/program.js";
import { recoverSmartAccountVaultKeys } from "../helpers/smart-account/recover.js";
import { smartAccountSpendInstruction } from "../helpers/smart-account/spend.js";
import { vaultKeys } from "../helpers/spend.js";
import {
  addressArgument,
  DEPOSIT,
  connect,
  depositToVault,
  send,
  shieldedWallet,
  syncedBalance,
} from "../common.js";

const settings = addressArgument("smart-account-spend", "settings");

const session = await connect({ prover: true });
const { client, rpc, wallet, keypair1, keypair2 } = session;
const vault = await smartAccountAddress(settings);
const recipient = ShieldedKeypair.generate();
const amount = 3_000_000n;

// 1. Recover.
const recovered = await recoverSmartAccountVaultKeys({
  client,
  settings,
  member: keypair2,
});
const keys = vaultKeys(
  client,
  vault,
  recovered.sharedSecrets,
  recovered.viewingKeys,
);

// 2. Deposit and sync.
const before = (
  await shieldedWallet(client, keys.address, keys.shielded)
).balance(SOL_MINT).amount;
await depositToVault(session, keys.address);
const funded = await syncedBalance(
  client,
  keys.address,
  keys.shielded,
  before + DEPOSIT,
);
console.log(`vault balance: ${before + DEPOSIT} lamports`);

// 3. Spend, built by Keypair 2 and approved by Keypair 1 and Keypair 2.
const spend = await smartAccountSpendInstruction({
  client,
  settings,
  approvers: [keypair1.signer, keypair2.signer],
  secrets: recovered.sharedSecrets,
  viewingKeys: recovered.viewingKeys,
  inputs: funded.balance(SOL_MINT).utxos,
  payments: [
    { recipient: recipient.shieldedAddress(), asset: SOL_MINT, amount },
  ],
});
console.log(`spend:    ${await send(rpc, wallet, [spend], { large: true })}`);

await syncedBalance(
  client,
  recipient.shieldedAddress(),
  LocalShieldedKeys.fromKeypair(recipient),
  amount,
);
const after = before + DEPOSIT - amount;
await syncedBalance(client, keys.address, keys.shielded, after);
console.log(`recipient received ${amount}; vault keeps ${after}`);
