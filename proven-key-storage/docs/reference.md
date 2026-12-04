# Proven key storage reference

Proven key storage keeps the shared viewing secret and the nullifier secret of a vault on chain, encrypted to each listed holder for recovery. A creator encrypts the secrets to each holder and a rotator encrypts them again at each rotation, the wallet approves the key record, an uploader writes it to chain, and the vault publishes it with its own signature. The storage program accepts a record only with a proof that each listed viewing public key opens the shared viewing secret, and only when each listed key is the registered viewing public key of its holder, so no creator or rotator can publish an entry that its holder does not open. The vault alone publishes and closes, and the holders decide what the vault signs. The creator, each rotator, their provers and the listed holders of an uploaded record can read the secrets. The holder set, every public key and the number of rotations are public.

The steps named here are the steps of the [flow](spec.md#flow) in `spec.md`, and its [properties](spec.md#properties) name what enforces each one.

## Glossary

`spec.md` defines [every other term](spec.md#terms).

- **SPL Record.** The Solana program `recr1L3PCGKLbckBqMNcJhuuyU1zgo8nBhfLVsJNwr5`. It stores bytes that only the account authority writes or closes.

## Constants

| Constant | Value | Use |
|---|---|---|
| `ENTRY_LABEL` | `"TSPP/sk/vk"` | Key schedule label of an entry ciphertext. |
| `NULLIFIER_LABEL` | `"TSPP/sk/nk"` | Key schedule label of the nullifier ciphertext. |
| `OLD_KEY_LABEL` | `"TSPP/sk/ok"` | Key schedule label of an old key ciphertext. |
| `REVIEW_LABEL` | `"TSPP/sk/rv"` | Key schedule label of a review copy. |
| `REVIEW_SEED` | `"key-record-review"` | Seed of the review account address. |
| `AGREEMENT_TAG` | `"CT_S"` | Domain tag of the agreement hash. |
| `SIGN_BOUND` | `4 * L`, with `L = 2^252 + 27742317777372353535851937790883648493` | A shared viewing secret is above it. `L` is the order of the X25519 base point. |
| `MAX_HOLDERS` | `17` | Largest number of entries, and the number of entry slots of the circuit. |
| `RECORD_HEADER` | `33` bytes | SPL Record account header, a version byte `1` and the authority. The record bytes follow. |

Each label is 10 ASCII bytes, the width the SPR key schedule takes. The four-letter tag is its ASCII bytes read as a big-endian 32-bit integer, as in SPR. A public key is 33 bytes, `0x04 || u`, with `u` little-endian and `u < 2^255 - 19`, as in SPR. A field element is 32 bytes big-endian and below the BN254 scalar modulus, as in SPR. `Poseidon` is the SPR Poseidon over BN254.

A shared viewing secret is in canonical form when it equals its RFC 7748 clamped form and, as a little-endian integer, `secret > SIGN_BOUND`. A clamped secret `s` shares its public key only with `8 * L - s`. At most one of the two is clamped and above `SIGN_BOUND`, so one public key has one canonical secret. SPR derives view tags from the secret bytes, so two holders with different secrets of one public key do not see the same notes. A random clamped secret is at or below `SIGN_BOUND` with probability under `2^-127`. A record with such a secret fails approval check 8 and proof check 1.

## Key record

The first 164 bytes are fixed, the entries follow, then the old keys, oldest first. `epoch` is little-endian.

```rust
pub struct KeyRecord {
    pub vault: Pubkey,
    pub shared_viewing_pubkey: [u8; 33],
    pub ephemeral_pubkey: [u8; 33],
    /// `Poseidon(nullifier_secret)`.
    pub nullifier_pubkey: [u8; 32],
    /// Nullifier secret as 31 big-endian bytes, encrypted to `shared_viewing_pubkey`.
    pub nullifier_ciphertext: [u8; 31],
    pub entry_count: u8,
    pub epoch: u16,
    pub entries: [Entry; entry_count],
    pub old_keys: [OldKey; epoch],
}

pub struct Entry {
    pub holder: Pubkey,
    pub viewing_pubkey: [u8; 33],
    pub ciphertext: [u8; 32],
}

pub struct OldKey {
    pub viewing_pubkey: [u8; 33],
    pub ephemeral_pubkey: [u8; 33],
    pub ciphertext: [u8; 32],
}
```

Old key `i` holds the `shared_viewing_pubkey` of epoch `i`, the `ephemeral_pubkey` of epoch `i + 1`, and the shared viewing secret of epoch `i` encrypted to the `shared_viewing_pubkey` of epoch `i + 1`. The rotator of an epoch writes one old key and every later rotator copies it unchanged, so the old key keeps the ephemeral key of the epoch that wrote it. SPR does not move notes to a new viewing key, so a holder needs every earlier secret to read earlier notes.

A decoder rejects a length other than `164 + 97 * entry_count + 98 * epoch`, an `entry_count` outside `1..=MAX_HOLDERS`, and entries not strictly ascending by `holder`, compared as 32 bytes in lexicographic order. A client decoder also rejects a public key outside the public key encoding or of low order, and a `nullifier_pubkey` that is not a field element.

```rust
fn lo(bytes: &[u8]) -> Field { Field::from_be_bytes(&bytes[..31]) }
fn hi(bytes: &[u8]) -> Field { Field::from_be_bytes(&bytes[31..]) }

fn encrypt(ephemeral: X25519Secret, recipient: [u8; 33], label: [u8; 10], plaintext: &[u8]) -> Vec<u8> {
    // RFC 7748 X25519, clamps the scalar, fails on an all-zero result.
    let dh = x25519(ephemeral, recipient.u);
    let agreement = Poseidon(
        AGREEMENT_TAG,
        lo(dh), hi(dh),
        lo(ephemeral.public), hi(ephemeral.public),
        lo(recipient), hi(recipient),
    );
    symmetric_apply(agreement, label, plaintext)
}
```

`ephemeral.public` is the 33-byte public key. `symmetric_apply` is the SPR Poseidon key schedule with AES-256-CTR. Opening is the same function with the recipient secret and the ephemeral public key. The three labels keep the key streams apart when two ciphertexts share an ephemeral key and a recipient. One secret has one ciphertext under a given key stream, so a ciphertext carries no authentication tag. The client draws the ephemeral secret inside the Encrypt step and takes none from its caller.

A holder opens a record in this order. It opens its entry with `ephemeral_pubkey` and `ENTRY_LABEL` to get secret `epoch`. It opens the nullifier ciphertext with secret `epoch`, `ephemeral_pubkey` and `NULLIFIER_LABEL`. For `i` from `epoch - 1` down to `0` it opens old key `i` with secret `i + 1`, `old_keys[i].ephemeral_pubkey` and `OLD_KEY_LABEL` to get secret `i`.

A creator or a rotator cannot encrypt to a holder whose registered viewing public key is outside the encoding or of low order, and the Encrypt step fails with `InvalidViewingKey`. The user registry accepts any 33 bytes. A rotation removes that holder or waits for a valid key.

## Client checks

The caller supplies `vault`, the epoch floor for a read, and for an approval the holder set the wallet has after the publication. The client reads the registry entries from chain. An approver takes the record bytes from the review copy, and reads `previous`, the current key record of the vault, from chain.

The client treats a missing record account or a nonexecutable System account with empty data as absent. The same rule permits registration at a prefunded registry address. An absent record account has no `previous`, and a read returns no record. A read with a floor above `0` then fails with `StaleEpoch`, since a closed record leaves a tombstone. A tombstone has discriminator `2`, the canonical bump and exactly two bytes. Reading it fails with `RecordClosed`.

The client rejects an unexpected account owner, discriminator or bump with `InvalidRecordAccount`.

**Approval.** A holder runs these before it signs a publication.

1. The record decodes, and `record.vault == vault`.
2. The publication names `sha256` of the checked bytes and the upload address. The client reads no upload, and program check 2 refuses an upload with other bytes.
3. The entry holders equal the supplied holder set.
4. Each entry's `viewing_pubkey` equals that holder's registered viewing public key. A holder with no registry entry fails with `ViewingKeyMismatch`.
5. If the vault has a registry entry, `nullifier_pubkey` equals the registered one.
6. With no `previous`, `epoch = 0`. With a `previous`, `epoch = previous.epoch + 1`, `nullifier_pubkey` equals the previous one, `old_keys[..previous.epoch]` equal the previous old keys byte for byte, the last old key holds `previous.shared_viewing_pubkey` and the record's `ephemeral_pubkey`, and `shared_viewing_pubkey` differs from the `viewing_pubkey` of every old key.
7. With a `previous`, the supplied wallet equals the stored one.
8. An approver with an entry opens the record, and read check 4 holds.

**Proposed instructions.** An approver of a stored wallet proposal reads the stored instructions back and passes them to `checkProposedInstructions` with the list it built from the record bytes. The check passes only when both lists have the same length and each pair of instructions has the same program, the same account addresses in the same order and the same data. A proposed account has each signer and writable flag of the rebuilt one and can have more, because a stored Squads v4 message merges the flags of an account over the whole message. Any other difference fails with `ProposalMismatch`.

**Read.** A holder runs these before it uses a recovered secret.

1. The record decodes, and `record.vault == vault`.
2. `shared_viewing_pubkey` and `nullifier_pubkey` equal the vault's registered keys. A vault with no registry entry fails with `RegistryMismatch`.
3. `record.epoch >= floor`, the lowest epoch the caller accepts.
4. Each recovered shared viewing secret is in canonical form and matches its public key, `shared_viewing_pubkey` for secret `epoch` and `old_keys[i].viewing_pubkey` for secret `i`. The nullifier secret matches `nullifier_pubkey`.

A read does not compare the entry keys with the user registry. It compares the entry holders with the wallet members only when the caller supplies them, and then a difference fails with `HolderSetMismatch`. The recover inside a rotation and the read of a review copy supply none. After a holder changes its own registered viewing key, every other holder still recovers. After a membership change without a publication, a holder that supplies no members still recovers, and a rotation still encrypts the next record.

**Close.** The client builds a close only if a current record exists, `record.vault == vault` and `record.epoch >= floor`, with a floor of `0` when the caller gives none. The close names `record.epoch`, the epoch the client read. It does not read the registry. A vault that changed its registry entry still closes its record.

**Close of an upload.** The client builds the SPL Record `CloseAccount` of an upload that no publication closed only if SPL Record owns the account, its version byte is `1`, and its authority is `vault`. The vault signs it, and the rent goes to the recipient the caller names, or to the vault. The close does not void an approved publication of that upload. The holder of the upload keypair can create the account again with the same bytes and the vault as authority, and the approved publication then executes. The team cancels the proposal in the wallet.

**Review copy.** The review account is an SPL Record account at `create_with_seed(upload, REVIEW_SEED, SPL Record)`. The upload keypair signs its creation as the base, and the uploader pays, writes and holds the authority. The client creates the upload and the review account with a System transfer and allocation in place of `CreateAccount`, and lamports sent to either address beforehand do not block a create. At a rotation its data after `RECORD_HEADER` is a fresh 33 byte ephemeral public key, then `encrypt(ephemeral, previous.shared_viewing_pubkey, REVIEW_LABEL, record_bytes)`. No record ciphertext uses `REVIEW_LABEL`. At a create the data is the record bytes. The client returns no review plan for a create with a supplied nullifier secret. An approver reads the account and runs the read checks on the current record, with no holder set. With no current record it returns the data unchanged. With one it opens its entry and opens the data with the current shared viewing secret. An account that SPL Record does not own, a version byte other than `1`, or a rotation copy of 33 bytes or fewer fails with `InvalidRecordAccount`. An ephemeral public key outside the encoding or of low order fails with `InvalidViewingKey`, and an approver with no entry in the current record with `NoEntry`. The client checks no authority and no tag, and the proposed instructions check binds the bytes. The uploader closes the account with SPL Record `CloseAccount`, and the rent goes to the recipient the caller names, or to the uploader.

Each call reads at the commitment the caller names, with a default of `confirmed`. The reads of one call are separate requests and not one snapshot of the chain.

The checks do not read the wallet. The caller derives the holder set from the wallet account and the membership change, and is responsible for it. A caller with a stale holder set approves a stale record. The checks do not store the epoch. A caller with no floor accepts an older record from a compromised RPC.

**Refusals**

| Error | Check |
|---|---|
| `MalformedKeyRecord` | Approval 1, read 1, decode |
| `VaultMismatch` | Approval 1, read 1, close |
| `UploadNotFrozen` | Close of an upload |
| `HolderSetMismatch` | Approval 3. Read, the caller supplied wallet members that differ from the entry holders |
| `ViewingKeyMismatch` | Approval 4. Encrypt, a holder with no registry entry |
| `RegistryMismatch` | Approval 5, read 2. Encrypt, a registered vault and another nullifier secret |
| `HistoryMismatch` | Approval 6. Encrypt, a create for a vault with a live record |
| `ProposalMismatch` | Proposed instructions |
| `WalletMismatch` | Approval 7 |
| `StaleEpoch` | Read 3, close. Read, no record and a floor above `0` |
| `InvalidViewingKey` | Encrypt, a holder key outside the encoding or of low order. Review copy, such an ephemeral public key |
| `NoEntry` | Recover, the holder has no entry. Review copy, an approver with no entry in the current record |
| `SecretMismatch` | Approval 8, read 4 |
| `RecordClosed` | Record account state, a closed `record` |
| `InvalidRecordAccount` | Record account state, any other state that is neither live nor absent. Recover, rotate and close with no current record. Review copy, no SPL Record account or a short copy. Registry read, an account that the registry does not own |

Secret handling follows the SPR TypeScript SDK rules. A failure during an open destroys every secret already recovered before the error leaves the client. `withRecordKeys` runs the read checks, opens the record, runs the function of the caller and destroys the secrets on every path. It returns the result of that function and the epoch of the record.

## Record account

The record account is the PDA `[b"record", vault]` under the storage program. Its data is a 35 byte header, then the `KeyRecord` bytes. The header is a discriminator byte, the canonical bump, the wallet kind byte and the 32 byte settings address. The kind is `0` for no wallet with a zero settings address, `1` for a Squads Smart Account and `2` for a Squads v4 multisig. A create writes the kind and the address, and no rotation changes them. The discriminator is `1` for a live record and `2` for a closed one. A closed record account holds the discriminator and the bump alone, two bytes. A holder strips the header and decodes the rest.

The program reads `record` in one of three states. An account not owned by the program and with no data is empty. An account owned by the program with discriminator `1` is live. An account owned by the program with discriminator `2` is closed. The program refuses any other account with `InvalidRecordAccount`.

A publication is this instruction list. The vault and the payer sign it. The payer can be the vault, and then the vault is the only signer of these instructions. The fee payer of the transaction is outside the list. The wallet's membership change runs ahead of it in the same transaction, since `publish` reads the signers of a Squads wallet.

1. The user registry `register` for the vault if it has no registry entry, else `update_keys` with `shared_viewing_pubkey`. The payer pays the registry rent.
2. `publish`.
3. Record `CloseAccount` of the upload, rent to the payer.

When the payer is the vault, the vault holds the rent of steps 1 and 2 before execution. Step 3 returns the upload rent after them. The uploader paid that rent and does not get it back.

## Reading program

A program reads the record of a vault from the `record` account in its own instruction. `Stored::record` of the interface crate takes the address, owner, and data of that account and the vault address, and runs these checks.

1. The storage program owns the account.
2. The discriminator is `1`. Discriminator `2` returns `RecordClosed` only when the account address and stored bump match the canonical PDA of `vault` and the data length is two bytes.
3. The bytes after the 35 byte header decode as a `KeyRecord`.
4. `vault` of the record is the vault address.

Every other failure returns `InvalidRecordAccount`. The live path derives no address. `publish` writes a record only to the PDA of the vault the record names, so an account that passes the four checks is that PDA. A closed tombstone carries no vault address, so the closed path derives the PDA to authenticate it.

The read does not compare the holders with the wallet members, the viewing public keys of the entries with the user registry, or `shared_viewing_pubkey` with the registry entry of the vault. The reading program compares the holders with its members. Program check 6 of `publish`, approval checks 4 and 5 and read check 2 cover the registry.

A program that calls `publish` or `close` by CPI signs as the vault with the seeds of its PDA. Ahead of `publish` it registers the keys of the record for the vault, or updates them, and it passes that registry account as `vault_record`. The `payer` of `publish` signs too. When the record account needs lamports, the `payer` is an account the System program owns with no data, since the rent moves by System `Transfer`.

## Instructions

| # | Tag | Instruction | Description | Access |
|---|---|---|---|---|
| 1 | `0` | `publish` | Verifies the proof for an upload and writes its bytes to the record account. | Vault and payer sign |
| 2 | `1` | `close` | Closes the record account permanently. | Vault signs |

The tag is the first byte of the instruction data. The program refuses instruction data of any length other than the tag plus the data of that instruction. A missing signature, an account that is not writable, another `system_program`, too few accounts, an unknown tag and a wrong data length return the standard Solana `ProgramError`.

### 1. publish

Verifies the proof for an upload and writes its bytes to the record account.

**Accounts**

1. `payer`. Signer, writable. Pays the rent of the record account. Can be `vault`.
2. `vault`. Signer.
3. `record`. Writable. The record account.
4. `upload`. The upload.
5. `system_program`. The System program.
6. `vault_record`. The user registry account of `vault`.
7. `settings`. Only with wallet kind `1` or `2`. The Smart Account settings account or the v4 multisig account.
8. `user_record`, one for each entry in entry order. The user registry account of the entry holder.

**Instruction data**

```rust
struct PublishIxData {
    /// `sha256` of the upload data after `RECORD_HEADER`.
    record_hash: [u8; 32],
    /// `groth16-solana` compressed points, `-A`, `B`, `C`, commitment, proof of knowledge.
    proof: [u8; 192],
    /// `0` none, `1` Squads Smart Account, `2` Squads v4. Present at a create and at a rotation.
    wallet_kind: u8,
}
```

The vault of a Squads wallet is the PDA at vault index `0`, and the program accepts no other index. For kind `1` the program is `SMRTzfY6DfH5ik3TKiyLFfXexV8uSG3d2UksSCYdunG` and the seeds are `["smart_account", settings, "smart_account", [0]]`. For kind `2` the program is `SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf` and the seeds are `["multisig", settings, "vault", [0]]`.

**Proof**

The proof comes from one gnark Groth16 circuit with `MAX_HOLDERS` entry slots. The private inputs are the shared viewing secret, the ephemeral secret, the nullifier secret, the previous shared viewing secret, and an old key flag constrained to `0` or `1`. The proof checks these.

1. `shared_viewing_pubkey` and `ephemeral_pubkey` are the public keys of their secrets. The shared viewing secret is in canonical form.
2. For each entry slot, the ciphertext is `encrypt(ephemeral, viewing_pubkey, ENTRY_LABEL, shared_viewing_secret)`. The viewing public key is canonical and the X25519 result is not zero.
3. `nullifier_pubkey = Poseidon(nullifier_secret)`, and the nullifier ciphertext is `encrypt(ephemeral, shared_viewing_pubkey, NULLIFIER_LABEL, nullifier_secret)`.
4. The previous secret is in canonical form. With the old key flag set, `previous_pubkey`, the `viewing_pubkey` of the last old key, is its public key and the old key ciphertext is `encrypt(ephemeral, shared_viewing_pubkey, OLD_KEY_LABEL, previous_secret)`. With the flag clear, the four old key elements of the statement are `0`.
5. The one public input equals `hash_chain(statement)`.

```rust
fn hash_chain(x: &[Field]) -> Field {
    x[1..].iter().fold(x[0], |h, next| Poseidon(h, next))
}

fn pair(bytes: &[u8]) -> [Field; 2] { [lo(bytes), hi(bytes)] }

fn statement(record: &KeyRecord) -> [Field; 81] {
    let mut x = vec![lo(record.vault), hi(record.vault), Field::from(record.epoch)];
    x.extend(pair(record.shared_viewing_pubkey));
    x.extend(pair(record.ephemeral_pubkey));
    for slot in 0..MAX_HOLDERS {
        let entry = record.entries[min(slot, record.entry_count - 1)];
        x.extend(pair(entry.viewing_pubkey));
        x.extend(pair(entry.ciphertext));
    }
    x.push(Field::from_be_bytes(record.nullifier_pubkey));
    x.push(Field::from_be_bytes(record.nullifier_ciphertext));
    match record.old_keys.last() {
        Some(old_key) => {
            x.extend(pair(old_key.viewing_pubkey));
            x.extend(pair(old_key.ciphertext));
        }
        None => x.extend([Field::ZERO; 4]),
    }
    x
}
```

`epoch` enters the statement as an integer, 32 bytes big-endian, and never as its two little-endian record bytes. A record with fewer than `MAX_HOLDERS` entries fills the remaining slots with its last entry. A repeated slot proves the same fact twice, so the circuit has no slot switch. The circuit passes `vault` and `epoch` through to the statement and constrains nothing else on them.

**Program checks**

1. `vault` and `payer` signed, `record` is the PDA of `vault`, and `record` is empty, live or closed.
2. `sha256` of the `upload` data after `RECORD_HEADER` equals `record_hash`. An upload shorter than `RECORD_HEADER` has no such data and fails with `RecordHashMismatch`.
3. Those bytes have the length of a `KeyRecord` with `entry_count` in `1..=MAX_HOLDERS`, the entries are strictly ascending by `holder`, and the `vault` field equals `vault`. Each failure is `MalformedKeyRecord`.
4. Create, when `record` is empty. `epoch = 0`. With kind `1` or `2`, `vault` is the vault of `settings`, else `WalletMismatch`. A closed `record` fails here with `RecordClosed`, after checks 2 and 3.
5. Rotation, when `record` is live. `epoch = stored epoch + 1` with no wrap at `65535`, `nullifier_pubkey` equals the stored one, the old keys before the last equal the stored old keys byte for byte, the last old key holds the stored `shared_viewing_pubkey` and the new `ephemeral_pubkey`, and the new `shared_viewing_pubkey` differs from the `viewing_pubkey` of every old key. The kind and `settings` equal the stored ones, else `WalletMismatch`.
6. With kind `1` or `2`, the wallet program owns `settings`, its data is a settings account of that program, and the key of each signer in it with the vote permission, value `2` in the permission mask of both programs, is the `holder` of an entry. Such a signer with no entry fails with `MemberMissing`, another `settings` account, an unknown kind and a missing `settings` account with `WalletMismatch`. Entries of other holders pass. For each entry, the user registry owns its `user_record`, its data is a `UserRecord`, the account is the registry PDA of `holder` at the bump it stores, and its viewing public key equals the `viewing_pubkey` of the entry. Fewer `user_record` accounts than entries fail with `NotEnoughAccountKeys`. The program does not read an account after them. The user registry owns `vault_record`, its data is a `UserRecord`, the account is the registry PDA of `vault` at the bump it stores, and its viewing and nullifier public keys equal `shared_viewing_pubkey` and `nullifier_pubkey`. Any other `vault_record` fails with `RegistryMismatch`.
7. The program builds `statement` from the bytes and verifies the proof against the public input `hash_chain(statement)`. A `nullifier_pubkey` that is not a field element fails with `InvalidProof`.
8. The program allocates or resizes `record`, moves `rent_minimum.saturating_sub(record.lamports)` from `payer`, and writes the bytes. It creates the account with System `Transfer`, `Allocate` and `Assign`, so lamports sent to the address beforehand do not block a create. A smaller record leaves its excess lamports in the account.

`lo(previous_pubkey)` holds the `0x04` tag and is never `0`, so a proof with the flag clear does not verify at a rotation.

The program does not read the owner or the authority of `upload`. `record_hash` is in the message the vault signs, so any account with those bytes serves `publish`. Step 3 of the publication still needs an upload the vault can close.

Beyond check 6 the program does not check the holders. They are public, and approval check 3 covers them. The registry instruction of the publication runs ahead of `publish`, and program check 6 reads the keys it wrote. A creator or a rotator that lists its own viewing public key under another holder's address has a valid proof, and program check 6 refuses the record. A holder that changes its registered viewing key after the encryption makes the publication fail, and a new record repairs it.

**Refusals**

| Error | Check |
|---|---|
| `InvalidRecordAccount` | 1 |
| `RecordHashMismatch` | 2 |
| `MalformedKeyRecord` | 3 |
| `RecordClosed` | 4 |
| `EpochMismatch` | 4, 5 |
| `NullifierKeyChanged` | 5 |
| `HistoryChanged` | 5, the earlier old keys or the last old key |
| `SharedKeyReused` | 5 |
| `ViewingKeyMismatch` | 6, an entry |
| `RegistryMismatch` | 6, the vault |
| `InvalidProof` | 7 |
| `WalletMismatch` | 4, 5, 6, the kind or `settings` |
| `MemberMissing` | 6, a signer that can vote with no entry |

**Prover**

The creator or the rotator gives the prover the record bytes, the shared viewing secret, the ephemeral secret, the nullifier secret, and the previous shared viewing secret. At create the creator gives the shared viewing secret as the previous one, so proof check 4 needs no switch on the canonical form. The prover returns the 192-byte proof. It derives every statement element from the record bytes.

### 2. close

Closes the record account permanently and sends its lamports above the rent of two bytes to `recipient`.

**Accounts**

1. `vault`. Signer.
2. `record`. Writable. The record account.
3. `recipient`. Writable.

**Instruction data**

```rust
struct CloseIxData {
    /// Epoch of the record the vault approved to close, little-endian.
    epoch: u16,
}
```

**Program checks**

1. `vault` signed, `record` is the PDA of `vault` and is live, and `recipient` is not `record`.
2. `epoch` equals the epoch of the stored record. A close that the vault approved ahead of a rotation fails.
3. The program resizes `record` to two bytes, sets the discriminator to `2`, keeps the bump, and moves the lamports above the rent of two bytes to `recipient`.

**Refusals**

| Error | Check |
|---|---|
| `InvalidRecordAccount` | 1, a `record` that is empty or in no known state, a wrong PDA, or `recipient` equal to `record` |
| `RecordClosed` | 1 |
| `EpochMismatch` | 2 |

A closed record account refuses `publish`. The vault never gets a record again, and its earlier shared viewing secrets are removed from the record account. Archived upload transactions still carry the encrypted record bytes, so a holder that kept its viewing secret can still decrypt them from ledger history.

## Limits

[spec.md](spec.md#limits) has the limits.
