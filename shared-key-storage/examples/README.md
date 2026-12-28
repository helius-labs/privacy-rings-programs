# Shared Key Storage examples

Scripts that run every flow of [`design.md`](../design.md) for a private
wallet with three members who share one viewing key: a Squads smart account
([`smart-account/`](smart-account/)).
Each script works on a real key record and asserts that the members recover
the shared keys from it.

| Script    | What it does                                                                            |
| --------- | --------------------------------------------------------------------------------------- |
| `create`  | Creates the wallet for Keypair 1, Keypair 2 and Keypair 3 and publishes key record 0    |
| `rotate`  | Swaps the third member (Keypair 3 and Keypair 4) and the shared viewing key, atomically |
| `recover` | Recovers the keys as each member and reads the vault's private balance                  |
| `spend`   | Deposits 0.01 SOL to the vault and pays a shielded recipient with the shared keys       |
| `close`   | Closes the vault's key record and its pointer                                           |

Run `create` first; it prints the address the other scripts take. They can
then run in any order and any number of times, except that nothing works
after `close`: the vault stays in the user registry, so `create` cannot
publish for it again.

## Members

Keypair 1 is your wallet. It pays every fee and rent, and its shielded keypair is
derived from its secret key. Keypair 2, Keypair 3 and Keypair 4 are derived from your
wallet's secret key too, so every script can act as each of them without
storing keys. In a real wallet they are separate people with their own keys.

Every script ends by having each member recover the shared viewing key, the
nullifier key and one viewing key per epoch from the vault's current record,
and by checking that a member who left cannot.

### smart-account

All three are Squads signers with every permission, and the threshold is 2.
Keypair 1 and Keypair 2 approve each transaction. Before co-signing a register or a
rotation, each of them checks the frozen upload, the key history, its own
entry and the exact instructions (`checkProposedKeyRecord`,
`checkMemberEntryDecrypts`, `checkInstructionsMatch`). The vault signs through `executeTransactionSyncV2`; a rotation changes the signer
with `executeSettingsTransactionSync` in the same transaction.

## SDK calls

Each script spells out the calls of its flow, numbered as in
[`design.md`](../design.md). Squads-specific code lives in
[`helpers/`](helpers/).

| Flow step         | SDK call                                                                                   | Script                  |
| ----------------- | ------------------------------------------------------------------------------------------ | ----------------------- |
| Assemble signers  | `memberToKeyRecipient`, `extractKeptKeyRecipients`                                         | create, rotate          |
| Encrypt           | `createKeyRecord`, `rotateKeyRecord`                                                       | create, rotate          |
| Upload            | `prepareKeyRecordUpload`                                                                   | create, rotate          |
| Check (approvers) | `checkProposedKeyRecord`, `checkMemberEntryDecrypts`, `checkInstructionsMatch`             | create, rotate          |
| Register, Rotate  | `createKeyRecordInstructions`, `updateKeyRecordInstructions` (in `helpers/smart-account/`) | create, rotate          |
| Read              | `fetchCurrentKeyRecord`                                                                    | create, rotate, recover |
| Decrypt           | `recoverVaultSecrets`                                                                      | create, rotate, recover |
| Remove            | `removeRecordInstructions`                                                                 | close                   |

## Helpers

The SDK only builds the instructions a vault signs. [`helpers/`](helpers/)
holds what a private wallet needs on top of that. It is reference code for
these examples, not a supported API:

- `helpers/smart-account/`: instruction encoders and account decoders for the
  Squads program, and the create, register, rotate, recover and spend flows
  wrapped in its instructions.
- `helpers/spend.ts`: the SPP `transact` built and proved as the vault with
  the keys recovered from a key record.
- `helpers/cpi.ts`: the compact payload Squads takes for the
  inner instructions the vault signs.

## Run

Use Node.js 24+ and pnpm. The SDK and the examples are one pnpm workspace:
install once from `shared-key-storage/`, then build the SDK, since the
examples import its compiled package. Fund the wallet with about 0.1 SOL on
the selected cluster.

```bash
(cd .. && pnpm install)
(cd ../sdk && pnpm build)
export SOLANA_RPC_URL='https://devnet.helius-rpc.com/?api-key=YOUR_KEY'
pnpm smart-account-create
pnpm smart-account-rotate <settings>
pnpm smart-account-recover <settings>
pnpm smart-account-spend <settings>
pnpm smart-account-close <settings>
```

The wallet defaults to `~/.config/solana/id.json`; set `PAYER_KEYPAIR` to use
another file.

## Tests

```bash
pnpm test                    # helper unit tests
export SOLANA_DEVNET_RPC_URL='https://devnet.helius-rpc.com/?api-key=YOUR_KEY'
export SOLANA_MAINNET_RPC_URL='https://mainnet.helius-rpc.com/?api-key=YOUR_KEY'
pnpm test:devnet             # create, register, spend and rotate on devnet
pnpm test:mainnet            # the same flows on mainnet
```

Each command builds the SDK first. The network tests run the flows for
a Squads smart account, and are the tests that send the
SDK's instructions in whole transactions. They need only the selected
network's RPC URL, and check the cluster's genesis hash and deployed
programs before funding accounts. The payer defaults to
`~/.config/solana/id.json` (override with `ZOLANA_PAYER_KEYPAIR`) and needs
at least 0.1 SOL.
