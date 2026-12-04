# Proven Key Storage

Keeps the shared viewing secret and the nullifier secret of a vault on chain, encrypted to each holder of the wallet behind it.

The storage program in `program/` accepts a record only with a Groth16 proof that each listed viewing public key opens the shared viewing secret, and only when each listed key is the registered viewing key of its holder. Holders that do not trust each other can rely on the record. The sibling [`shared-key-storage`](../shared-key-storage/) package stores the record on SPL Record with no proof. [`docs/design.md`](docs/design.md) has the reasons and the trust model, [`docs/spec.md`](docs/spec.md) the flow, the properties and the limits, and [`docs/reference.md`](docs/reference.md) the exact byte layouts, instructions and checks.

## Parts

| Path | Content |
|---|---|
| `sdk/` | `@heliuslabs/proven-key-storage`, the TypeScript client. |
| `examples/` | Integrator code. One runnable script per operation on a Squads smart account, a Squads v4 multisig and a Swig wallet, with the wallet glue in `helpers/`. |
| `e2e/` | The in-process suite and the devnet suite. Each runs the example scripts and the refusals on each wallet. |
| `interface/` | Record layout, statement, errors and instruction builders of the program. |
| `program/` | The storage program, `publish` and `close`. |
| `prover/` | The circuit in `circuits/`, the host prover, the key setup and the reference encryptor. |

## Flow

```ts
import { checkProposedInstructions, closeKeyRecordReviewInstructions, createKeyRecord, fetchProposedKeyRecord, publishKeyRecordInstructions, rotatedKeyRecord, withRecordKeys } from "@heliuslabs/proven-key-storage";

// `prover` receives every secret of the record and returns the proof.
const context = { rpc, client, prover };

// Creator. Encrypts to the registered viewing keys of `holders` and sends nothing. A rotator calls `rotatedKeyRecord` for the next epoch.
const proposal = await createKeyRecord(context, { vault, holders, uploader, upload });

// Uploader. Writes the review copy ahead of the vote. Only a current holder opens the copy of a rotation.
await send(proposal.review);

// Approver. Reads the record bytes from the review copy, checks them against the current record and the registry, then builds the publication. `upload` and `proof` are in the proposed `publish` instruction.
const record = await fetchProposedKeyRecord(context, { vault, floor, upload, member: approver });
const instructions = await publishKeyRecordInstructions(context, { vault, wallet, holders, record, upload, proof, approver });

// Approver. Refuses unless the proposal holds the instructions built above. A changed review copy fails here.
checkProposedInstructions({ rebuilt: instructions, proposed });

// Uploader. Sends the plan after the wallet approved `instructions`. Its last instruction hands the upload to the vault, and the wallet then executes.
await send(proposal.plan);

// Uploader. Closes the review account after the publication and gets its rent back.
await send(await closeKeyRecordReviewInstructions({ upload, uploader }));

// Holder. Runs the read checks, opens the record, and destroys the secrets after `use`. Store `epoch` as the next `floor`.
const { result, epoch } = await withRecordKeys(context, { vault, holders, member: { holder, key: viewingKey }, floor }, ({ secrets }) => use(secrets));
```

Each call runs the checks of its role before it returns. `fetchCurrentKeyRecord` returns the checked record and its stored wallet with no secrets, `recoverRecordKeys` returns the secrets for the caller to destroy, and `closeKeyRecordInstructions` builds the close. No call returns an unchecked record. A publication also takes a `payer` when the vault does not pay the rent. [`examples/`](examples/README.md) runs the flow behind a wallet.

### Who reads the record bytes

Each listed holder opens every secret of the vault from the record bytes. Until the approval the chain has the bytes of a rotation only in the review copy, and only a current holder opens it. The package sends nothing, and no program enforces the rules below.

- The uploader sends `review` ahead of the vote and `plan` after it.
- A proposed holder reads the bytes of a rotation from chain once the upload lands, after the vote.
- The review copy of a create is plain. A create with a supplied `nullifier` has no `review`, and its creator sends the bytes to the approvers over a private channel.
- An approver that cannot get the bytes must not vote. The publication names only their hash, and no check runs on a hash.

The bytes stay on chain when the execute fails or the wallet keeps its members.

## What the caller owns

- **Poseidon.** Call `initializePoseidon()` from `@heliuslabs/spr/keypair` once before any other call. Without it each read refuses with `MalformedKeyRecord`.
- **The holder set.** The checks take it as an input. Derive it from the wallet account and the membership change.
- **The wallet.** A publication is an instruction list with no attached signer. The vault signs it, and the payer signs it too. Sign it as the vault, or wrap it in the wallet's execution.
- **The wallet kind.** Name the wallet at the create, a Squads Smart Account or a Squads v4 multisig with its settings address, or none. The record keeps it, and a record of kind none has no member check.
- **The membership change.** Put it in the same transaction as the publication, ahead of the publication. The program reads the signers when `publish` runs.
- **The signers.** Each signer of a Squads wallet that can vote needs an entry. A record without one refuses with `MemberMissing`. A signer with no vote permission needs none.
- **The transaction version.** Send every transaction of the flow as a version 1 transaction with a compute unit limit and a loaded accounts data size limit, a version 1 transaction with no loaded accounts data size limit gets a limit of zero.
- **The compute unit limit.** An execute of a publication needs a compute unit limit above the default.
- **The payer.** A payer other than the vault signs the executing transaction.
- **Stored proposals.** With stored wallet proposals (Squads v4), an approved publication stays executable until cancelled. A second approved publication for the same epoch refuses with `EpochMismatch` once the first executes, and an approved close refuses with it after a rotation. Cancel each approved publication the team no longer wants.
- **The check before an execute.** The program compares the record with the signers of a Squads wallet alone, and the holder set of an approval can be stale at the execute. Run the approver check again right before the execute.
- **The upload.** Send the plan after the approval and ahead of the execute. With a wallet that approves and executes in one transaction, collect the signature of each approver first. An execute ahead of the upload refuses with `RecordHashMismatch`.
- **The review copy.** Send `review` ahead of the approval. Close the review account with `closeKeyRecordReviewInstructions` after the publication or after a refused proposal, the uploader signs and gets the rent.
- **An abandoned upload.** An upload whose publication never executes keeps its rent. `closeKeyRecordUploadInstructions` builds its close, and the vault signs it.
- **The nullifier secret before a close.** Recover and keep the nullifier secret before a close. A close removes the only copy on chain.
- **The rotator.** A rotation needs a current holder with an entry. A wallet whose members were all replaced cannot rotate.
- **A program that reads the record.** `Stored::record` of the Rust interface crate returns the live record of a vault from the address, owner, and data of the record account. It proves which record the chain holds and authenticates closed tombstones against the vault PDA. Compare `entries` with your members yourself.
- **A program that publishes by CPI.** `Publish` and `Close` of the same crate build the instructions. `Publish` takes the user registry account of the vault and of each holder. Register the keys of the record for the vault, or update them, ahead of `publish`. Sign as the vault with your PDA seeds, and pay from a System account.
- **The epoch floor.** Store the highest epoch you read and pass it as `floor`.
- **Membership drift.** Pass the wallet members as `holders` to `fetchCurrentKeyRecord` or `recoverRecordKeys`. A record with another holder set then refuses with `HolderSetMismatch`. A rotation repairs it.
- **The commitment.** Each read uses the context commitment, with a default of `confirmed`.
- **The prover.** It receives the secrets as the `witness`. `proven-key-storage-prove` is a local one. It reads the record and the four secrets as hex lines on stdin. The Rust `prove` runs one proof at a time in a process. The Go solver and the FFI bridge keep copies no caller can wipe.
- **Secrets.** `withRecordKeys` destroys the secrets after `use`. Call `destroySecrets` on what `recoverRecordKeys` returns. The package zeroes the witness after the prover returns.
- **The nullifier secret of a registered vault.** A create for a vault with a registry entry takes that secret as `nullifier`.

## Build and test

```sh
npm ci
just fetch-fixtures   # SPL Record, user registry, Squads and Swig programs from mainnet
just test-keys        # insecure test keys and the verifying key they pin
just build            # SDK, program and prover
just test             # Rust and TypeScript suites
just vectors          # regenerates sdk/test/vectors.json from the Rust reference encryptor
```

Go 1.27, the Solana CLI with its platform tools and Node 22 from 22.18 or Node 24 and later are required for the workspace tests. The proving key in `prover/build/` is not committed. `just test-keys` writes it.

`npm run test:devnet --workspace e2e` runs the devnet suite against a test deployment of the program with the insecure test key, and anyone can forge a proof for that deployment. The suite reads `SOLANA_RPC_URL` and `PAYER_KEYPAIR`. Use that deployment for test vaults only.

Run the first five commands in that order on a fresh clone. `just fetch-fixtures` reads the programs from the RPC in `SOLANA_MAINNET_RPC_URL`, with the public mainnet node as the default, writes them to `fixtures/` and checks them against `fixtures.sha256`. `just test` does not fetch. After an upstream upgrade `just replace-fixture-checksums` writes the new checksums.

## Before production

- The committed verifying key comes from a fixed public seed. Anyone can forge a proof for it. Run the setup binary without `--insecure-test-keys` and build the program without the `insecure-test-setup` feature. A setup that one party runs leaves that party able to forge a proof, and a deployment needs a setup ceremony.
- The program address in `interface/src/lib.rs` and `sdk/src/store.ts` belongs to a local keypair. Replace both with the deployed address.
