# Proven Key Storage examples

Scripts that run each operation of [`docs/spec.md`](../docs/spec.md) for a wallet of three members and an auditor, on a Squads smart account ([`smart-account/`](smart-account/)), on a Squads v4 multisig ([`squads-v4/`](squads-v4/)) and on a Swig wallet ([`swig/`](swig/)). Each script works on a real key record, and each recipient recovers the keys from it.

| Script | What it does |
|---|---|
| `create` | Creates the wallet of Alice, Bob and Carol and publishes key record 0 |
| `rotate` | Publishes the next key record and swaps Carol and Dave in the same transaction |
| `recover` | Recovers the keys as each recipient of the current record |
| `spend` | Deposits to the shielded balance of the vault and pays a new shielded recipient with the recovered keys |
| `close` | Closes the key record of the vault, permanently |

Run `create` first. It prints the address the other scripts take as their one argument. `rotate` and `recover` then run in any order and any number of times. `spend` is in `smart-account/` and `swig/`, and needs a Helius devnet URL for the pool indexer and prover. After `close` the vault never gets a record again.

Each script exports its flow as a function of a session. The suites in [`../e2e/`](../e2e/) call the same functions on an in-process chain and on devnet.

## The order of a publication

Ahead of the approval the chain has the record bytes of a rotation only in a review copy that the current holders open.

1. The creator or the rotator encrypts and proves on its own machine.
2. The uploader writes the review copy to chain. At a rotation it is the record bytes encrypted to the current shared viewing key. At a create it is the plain record.
3. Each approver reads the record bytes from the review copy, builds the publication again from them, and compares it with the instructions it is asked to approve.
4. The uploader writes the record bytes to chain.
5. The wallet executes the publication.
6. The uploader closes the review account.

The scripts pass the upload address and the proof to each approver from the proposal object. Both are in the `publish` instruction the approver is asked to approve, and the instruction compare refuses any other value. [`helpers/review.ts`](helpers/review.ts) has the three calls. Here one process plays each person.

## Cast

Alice is your wallet. It pays each fee and rent. Bob, Carol, Dave and the auditor have keys derived from the secret key of your wallet, so each script acts as each of them and stores no key. In a product they are separate people.

The record is encrypted to the wallet members and to the auditor. The auditor reads the shared viewing key, each earlier key and the nullifier secret, and is never a signer of the wallet. Only the check of the approvers keeps the auditor in the record. `AUDITOR` in [`common.ts`](common.ts) turns it off.

### smart-account

The three members are Squads signers with every permission, and the threshold is 2. Alice and Bob approve. They sign one synchronous transaction that, at a rotation, replaces the signer set and then has the vault publish. The storage program refuses a record with no entry for a signer that can vote.

### squads-v4

The three members have every permission, the threshold is 2, and the multisig is autonomous. A publication is a stored vault transaction. Alice and Bob each read the stored instructions back, build the publication again from the record bytes, compare the two and vote. The upload follows the votes, and a member then executes. A rotation stores the member change as a config transaction of its own, and one Solana transaction executes the member change and then the publication. The storage program refuses a record with no entry for a member that can vote.

### swig

Alice holds the root role, the one role that publishes and changes members, so Alice is the one approver. Bob and Carol hold member roles, with the right to call the shielded pool alone. Bob spends on his own. A rotation adds and removes a member role in the transaction of the publication. The storage program has no member check for a Swig wallet.

## Helpers

[`common.ts`](common.ts) has the session, the cast, the send helpers, the local prover and the steps each wallet shares. `helpers/spend.ts` builds and proves the pool `transact` of the vault through the SPR client. The rest of [`helpers/`](helpers/) is wallet glue, the Squads calls through `@sqds/smart-account-core` and `@sqds/multisig-kit`, and a Swig client written by hand. It is reference code for the examples and no supported API.

## Run

The scripts need Node 22 from 22.18 or Node 24 and later, a devnet RPC, the built SDK and the local prover.

```sh
npm ci                # in the directory above
just test-keys        # the proving key of the local prover
just build            # the SDK and the prover binary the scripts call
export SOLANA_RPC_URL='https://devnet.helius-rpc.com/?api-key=YOUR_KEY'
cd examples
npm run smart-account-create
npm run smart-account-rotate <settings>
npm run smart-account-recover <settings>
npm run smart-account-spend <settings>
npm run smart-account-close <settings>
npm run squads-v4-create
npm run squads-v4-rotate <multisig>
npm run squads-v4-recover <multisig>
npm run squads-v4-close <multisig>
npm run swig-create
npm run swig-rotate <swig>
npm run swig-recover <swig>
npm run swig-spend <swig>
npm run swig-close <swig>
```

The payer is the default keypair of the Solana CLI, `~/.config/solana/id.json`. Set `PAYER_KEYPAIR` for another file. A `create` moves 0.02 SOL to the vault for the rent of its registry entry and of its record.

The storage program on devnet has a test verifying key, and anyone can forge a proof for it. Use it for test vaults only.
