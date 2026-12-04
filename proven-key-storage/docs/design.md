# Proven key storage design

A vault keeps its shared viewing secret and its nullifier secret in one key record in Solana accounts. Each holder opens both with its own viewing key, and the vault signature decides the current record.

A shared wallet signs as one vault. Each member needs both secrets, and the member set changes. The [specification](spec.md) has the terms, the flow, the checks and the limits, and the [reference](reference.md) the exact layouts.

## One record holds every secret a holder needs

A holder opens the current record with its own viewing key and recovers the current shared viewing secret, the nullifier secret and each earlier shared viewing secret.

- The record encrypts the current shared viewing secret to the registered viewing key of each holder.
- It encrypts the nullifier secret to the current shared viewing key, and each replaced shared viewing secret to the key that replaced it.
- A rotation encrypts one secret per holder and appends one [old key](spec.md#terms). A record with each earlier secret encrypted to each holder grows with holders times rotations.
- An added holder then [reads the full history](spec.md#limits).

## The vault signature is the only authority

The storage program accepts a publication and a close from the vault alone, and the wallet behind the vault decides when the vault signs.

- The program needs no wallet account to publish. One flow serves each wallet that can sign as the vault, and [`examples/`](../examples/README.md) runs it behind Squads and Swig. A program that required a member list would serve one wallet product.
- In return [the program checks the members of a Squads wallet alone](spec.md#a-record-of-a-squads-wallet-lists-each-signer-that-can-vote).

## The record remembers its wallet

The record account stores the wallet kind and the settings address of the create, so no publication skips the member check by leaving an account out.

- At each publication the program reads the signers of the stored Squads settings account and refuses a record with no entry for one of them that can vote.
- A rotation under another kind or settings address refuses.
- Rejected, a member check only when the caller passes the wallet account. A rotator then drops the check with the account.

## The proof removes trust in the ciphertext

The storage program refuses a ciphertext that does not open and a changed history, and holders that do not trust each other need no check of an approver for either. The cost is a prover that sees each secret and a trusted setup. The sibling [`shared-key-storage`](../../shared-key-storage/) package is the backup with no proof, for holders that are one entity.

## A proposed holder reads the record after the vote

Ahead of the vote the chain has the record bytes of a rotation only in a copy that the current holders open, and a proposed holder reads them from the upload after the wallet approved them.

- Each listed holder opens every secret of the vault from the record bytes. An upload ahead of the vote would give a proposed holder the secrets with no approval.
- The approvers read the bytes from a review copy on chain. At a rotation it is encrypted to the current shared viewing key, a key each current holder opens and no holder that the rotation adds does. A signer with no entry in the proposed record opens no secret from the bytes.
- A create has no current key, and its review copy is plain. [The specification](spec.md#a-proposed-holder-reads-the-secrets-after-the-vote) names the one create without a review copy.
- The approval names the hash of the bytes, and the program [refuses an upload with other bytes](spec.md#properties). An approver that cannot get the bytes must not vote.
- The uploader sends the bytes after the vote. They stay on chain when the execute fails.

## The system trusts five parties

A failure of each party below has the stated cost, widest reach first.

1. **The creator, each rotator and their provers.** The creator draws the first shared viewing secret and, for a vault with no registry entry, the nullifier secret. A rotator draws each new secret and opens the earlier ones. The prover receives them. Each can hand any secret to anyone, and no check detects it. The creator can be any party. Each of them, and an uploader with the plan, can also put the record bytes on chain ahead of the vote.
2. **The vault signature.** Approvers that sign without the package checks publish what the creator or the rotator gave them. An approving quorum can still create with kind none, or keep a former member as a recipient. The chain then enforces only the [properties](spec.md#properties) of the program and of the proof.
3. **The RPC of the caller.** The package checks hold only for the account bytes the RPC returns. The epoch floor the caller stores refuses an older record. No package check refuses false registry keys. False registry keys make a creator or a rotator encrypt every secret to a key the RPC chose. When the RPC of each approver returns the same false keys, the wallet approves, the upload discloses the secrets to that key, and the program refuses the publication.
4. **The user registry.** With a wrong registry entry the record encrypts the secrets to a wrong key.
5. **The setup of the verifying key.** A party that knows the setup randomness proves a false statement. The committed [verifying key](../interface/src/verifying_key.rs) comes from a public seed and is a test key.
