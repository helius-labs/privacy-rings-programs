# Proven key storage specification

Only the vault replaces its key record, and each holder listed under its own viewing key recovers every secret of the vault from it.

The storage program enforces the second half with a proof. [design.md](design.md) has the reasons and the trust model.

## Terms

- **Vault.** The address a shared wallet signs with. Its secrets are the shared viewing secret, replaced at each rotation, and the nullifier secret, never replaced.
- **Holder.** A wallet member that the record lists by address and viewing public key.
- **Key record.** The encrypted secrets of one epoch, with one entry per holder and one old key per earlier epoch. [reference.md](reference.md#key-record) has the byte layout.
- **Entry.** One holder address, its viewing public key, and the current shared viewing secret encrypted to that key.
- **Old key.** One replaced shared viewing public key, the ephemeral public key of its rotation, and the replaced shared viewing secret encrypted to the shared viewing key that replaced it. A rotation adds one old key and copies the earlier ones unchanged.
- **Epoch.** The number of old keys, `0` at a create.
- **Upload.** An SPL Record account with the bytes of a proposed record.
- **Review copy.** An SPL Record account with the bytes of a proposed record for the approvers, at an address derived from the upload address. At a rotation the bytes are encrypted to the current shared viewing key. At a create they are plain.
- **User registry.** The SPR program with the registered viewing public key of each holder, and the viewing and nullifier public keys of the vault.
- **Package.** The client in [`sdk/`](../sdk/src/flow.ts). The caller is the code that calls it and wraps its instructions in the wallet.

## Flow

Steps 1 to 5 make a record current, and each fixes one thing.

1. **Encrypt.** The creator reads the registered viewing key of each holder, draws a new shared viewing key and encrypts the record. At a create the approvers name the wallet kind in step 3, and the record keeps it. At a rotation a rotator does the same. The rotator is a holder and opens the current record first. A prover returns the proof. The step fixes the record bytes and sends no transaction.
2. **Review.** The uploader writes the review copy to chain. Each current holder opens the copy of a rotation with the current shared viewing secret, and a holder that the rotation adds has no such secret. [The copy of a create is plain](#a-proposed-holder-reads-the-secrets-after-the-vote).
3. **Approve.** Each approver reads the record bytes from the review copy. The proof and the upload address are in the proposed publication. For each approver the package reads the current record and the registry, and runs the approval checks on the bytes. It returns the publication, the instruction list the vault signs. The publication contains the hash of the checked bytes and the upload address, and the vault signs no other bytes. The approver compares it with the proposed instructions, and a changed review copy fails the decode, the approval checks or the comparison. An approver that cannot get the bytes must not vote.
4. **Upload.** After the wallet approved, or after each approver signed the transaction of step 5, the uploader pays for a new account at the upload address, writes the record bytes and gives the account authority to the vault. [Each listed holder can open them from here](#a-proposed-holder-reads-the-secrets-after-the-vote).
5. **Publish.** The wallet executes the publication as the vault. The publication registers the shared viewing key of the vault, makes the upload the current record and closes the upload.
6. **Recover.** The package reads the current record and runs the read checks. The holder opens its entry to the current shared viewing secret, opens the nullifier secret with it, then opens the old keys from newest to oldest. Each recovered secret must match its public key in the record.
7. **Close.** The vault closes the record. Property 9 states what follows.

## Properties

The table names what enforces each property.

| # | Property | Enforced by |
|---|---|---|
| 1 | Only the vault publishes and closes. | Program requires the vault signature |
| 2 | The vault signs the exact record bytes. | Program compares the signed hash with the upload |
| 3 | A rotation adds one epoch and one old key, keeps the earlier old keys and the nullifier key, and reuses no earlier shared viewing key. | Program |
| 4 | Each ciphertext opens to the secret of its public key. | Proof, verified by the program |
| 5 | The entries list the holder set the caller names, each under its registered viewing key. | Program for the registered key, package at approval for the holder set |
| 6 | The record has the keys the registry holds for the vault. | Program at publication, package at read |
| 7 | A reader accepts no record below its epoch floor. | Package at read, the caller stores the floor |
| 8 | Ahead of the approval only a current holder reads the record bytes of a rotation from chain. | Package encrypts the review copy to the current shared viewing key. No check holds the upload back, the uploader sends it after the approval |
| 9 | A closed record stays closed. | Program |
| 10 | A record of a Squads wallet has an entry for each current signer that can vote. | Program at each publication |

The checks are in [`check.ts`](../sdk/src/check.ts) and [`publish.rs`](../program/src/publish.rs), the proof statement in [`circuit.go`](../prover/circuits/keyrecord/circuit.go). [reference.md](reference.md) lists each check, account and statement element.

## The proof shows that the ciphertexts open

The proof establishes four facts about the record bytes the program reads, and nothing about whose keys they are.

1. The prover knows the secret of the shared viewing public key.
2. Each entry ciphertext is that secret, encrypted to the viewing public key of the entry.
3. The nullifier ciphertext is the preimage of the nullifier public key, encrypted to the shared viewing key.
4. At a rotation the newest old key is the secret of the replaced shared viewing key, encrypted to the new one.

The proof statement has no holder address. A creator or a rotator that lists its own key under the address of another holder has a valid proof. Property 5 names the check that refuses such a record at publication. The proof shows nothing about the randomness of the creator or the rotator, or about who else received the secrets.

## A record of a Squads wallet lists each signer that can vote

At each publication the program refuses a record with no entry for a current signer of its Squads wallet that can vote. A signer with no vote permission needs no entry. The record account stores the wallet kind and the settings address from the create, and the program reads the signers of that account. Four limits remain.

1. The kind is fixed at the create, and a record of kind none has no member check.
2. A record can list recipients that are no signer, and signers that cannot vote.
3. A signer change after the publication is not prevented, and a read with the wallet members as holders detects it. A signer removed ahead of `publish` and added back after it has no entry, and the same read detects it.
4. A member change in the transaction of a publication runs ahead of `publish`, since the program reads the signers when `publish` runs.

The package ties the rest. At approval it refuses a record with holders other than the set the caller names, and a rotation under another wallet than the stored one. The caller derives the holder set and the wallet from the wallet account, and a caller with a wrong set approves a wrong record.

## A proposed holder reads the secrets after the vote

A holder listed in the record bytes opens every secret of the vault, and until the approval the chain has the bytes of a rotation only in the review copy, encrypted to the current shared viewing key. The rules for the caller follow.

1. The uploader sends the review plan ahead of the vote and the upload plan after it.
2. Each current holder opens the review copy of a rotation. A holder that the rotation removes opens it too, and has no entry in the record. An approver with no entry in the current record cannot open it. A current holder that sends it the bytes decides alone and ahead of the approval, and an approver that the proposed record lists then opens every secret of the vault. Such an approver does not vote where the other approvers reach the threshold.
3. The review copy of a create is plain, and each proposed holder reads it ahead of the vote. The secrets of a vault with no registry entry are new. A vault with a registry entry has a nullifier secret already, and its creator supplies that secret. The package returns no review plan for a create with a supplied nullifier secret, and such a creator sends the bytes to the approvers over a private channel.
4. A proposed holder reads the bytes of a rotation from chain once the upload lands, after the vote. A threshold of cancel votes can still cancel an approved Squads v4 proposal after the upload, and the proposed holder then keeps the bytes of a record the vault never published.
5. An approver that cannot get the bytes must not vote.

The review copy has no authentication tag. An approver builds the publication from the bytes it opened and compares it with the proposed instructions. A changed copy gives other bytes. They fail the approval checks, or they give another record hash and the comparison fails with `ProposalMismatch`.

No program enforces the order. An upload needs no vault signature, and a creator, a rotator or an uploader that holds the bytes can put them on chain ahead of the vote. A listed holder keeps the secrets when the execute fails or the wallet keeps its members.

## Limits

The limits below hold with every check passed.

1. **A removed holder keeps what it read.** The nullifier secret does not change, and a rotation withholds only later shared viewing secrets. A voter whose new permissions have no vote keeps what it read in the same way.
2. **An added holder reads the full history.** The old keys give it each earlier shared viewing secret.
3. **The holder set is public.** The record shows the vault, each holder address, each viewing public key and the number of rotations.
4. **An approved proposal stays executable.** With stored wallet proposals (Squads v4), an approved publication stays executable until cancelled. A second approved publication for the same epoch refuses with `EpochMismatch` once the first executes, and an approved close refuses with it after a rotation. The team cancels each approved publication it no longer wants. A member change and a publication in two stored proposals are not atomic, and a member with the execute permission can execute one alone.
5. **An approval can be stale at the execute.** The program compares the record with the signers of a Squads wallet alone, and the holder set of an approval can be stale at the execute. The approver check runs again right before the execute.
6. **A close removes the only copy on chain.** A holder recovers and keeps the nullifier secret before a close.
7. **A rotation needs a current holder with an entry.** A wallet whose members were all replaced cannot rotate.
8. **An execute of a publication needs a compute unit limit above the default.**
9. **A payer other than the vault signs the executing transaction.**
10. **A changed registry entry of the vault blocks each read and rotation.** A vault whose registered viewing key differs from the shared viewing key of the record refuses them with `RegistryMismatch`, until the vault registers the key of the record again.
11. **A changed registered key of a holder refuses the publication.** A holder that changes its registered viewing key after the encryption makes that publication refuse with `ViewingKeyMismatch`, and a new record repairs it.
12. **A holder merges notes with no vault signature.** An SPR merge needs the nullifier secret and no vault signature, so one holder, or a removed holder, merges the notes of the vault where merge is enabled. A move of the balance to a new vault is the only revocation.
13. **A repeated ephemeral key exposes the new secret.** No check covers the randomness of a creator or a rotator. A rotation under the ephemeral key of an earlier epoch repeats the key stream of each kept holder, and a former holder with the earlier secret then computes the new one.
14. **One transaction limits the approvers that sign it.** Every transaction of the flow is a version 1 transaction, with at most 4096 bytes, 12 signatures, 64 addresses and 64 instructions. Those bounds cap the approvers of a publication that each approver signs as a transaction signer, and a publication with approvals in separate transactions has no such cap.
15. **The compute budget of `publish` limits the rotations.** A record grows by one old key at each rotation, and `publish` hashes and checks the whole record, so the compute budget of one `publish` bounds the rotations ahead of the `u16` epoch. The number of rotations a vault reaches is not measured.
