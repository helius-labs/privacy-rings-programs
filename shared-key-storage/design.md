# Private Smart Account (Client)

A Squads smart account holds private balances in the privacy rings (SPP). Every signer can view the private smart account balance through a shared viewing key. Smart account key addition or rotation encrypts the shared viewing key to the new key. The spl record program stores the data, it does not check correctness of the encrypted data.

### Properties:

1. **Unchecked shared key ciphertext**, checks are client only. We assume that all  smart account member keys are owned by 1 entity.
2. **Rotation** flow is executed in the client and not enforced by the program.
3. **Removed signers** keep the viewing secrets and nullfier.
4. **Added signers** receive the full key history and can view every earlier balance.

## Flows

### 1. Create

1. **Derive.** Each initial signer derives its `ShieldedKeypair` (nullifier key and viewing key) from its Solana keypair.
2. **Assemble signers.**
3. **Encrypt.**
4. **Create.**
5. **Upload and check.**
6. **Register.**

### 2. Rotate

1. **Assemble signers.** A kept signer keeps the `kem_pubkey` of its previous entry. A new signer hands over its own.
2. **Recover.**
3. **Encrypt.**
4. **Upload and approve.**
5. **Rotate.**

### 3. Recover

1. **Read.**
2. **Check.**
3. **Decrypt.**

### 4. Remove

1. **Close.**
2. **After.**

## Using the recovered keys

The recovered keys let a signer view and spend the vault's private balance.

1. **Sync.**
2. **Build and prove.**
3. **Approve and send.**

## Encryption

ML-KEM-1024 + AES-256-GCM encrypt the shared key. HKDF-SHA3-512 derives the keys.

## Key Record

```rust
/// Borsh-serialized key record, stored as the data of an SPL Record account.
pub struct KeyRecord {
    /// The wallet account this record belongs to: the Squads Settings.
    pub account_id: Pubkey,
    /// 0 at create, incremented by every rotate.
    pub epoch: u64,
    /// Public key of the shared viewing secret.
    pub shared_viewing_pubkey: TaggedPubkey,
    /// Poseidon(nullifier_secret); rotate keeps it unchanged.
    pub nullifier_pubkey: [u8; 32],
    /// AES-256-GCM encryption of the 31-byte nullifier secret under a key
    /// derived from the shared viewing secret: ciphertext, 16-byte tag and
    /// 16-byte salt.
    pub nullifier_ciphertext: [u8; 63],
    /// One entry per Squads signer; the entry signers equal Settings.signers.
    pub entries: Vec<KeyEntry>,
    /// Every old viewing secret encrypted under a key derived from the shared
    /// viewing secret, oldest first.
    pub old_viewing_keys: Vec<EncryptedViewingKey>,
}

pub struct KeyEntry {
    /// The signer's Solana public key, as in Squads Settings.signers.
    pub signer: Pubkey,
    /// The signer's KEM public key.
    pub kem_pubkey: TaggedPubkey,
    /// KEM ciphertext of the encapsulation to `kem_pubkey`.
    pub kem_ciphertext: Vec<u8>,
    /// AES-256-GCM encryption of the shared viewing secret under a key derived
    /// from the encapsulated secret: ciphertext and 16-byte tag.
    pub ciphertext: Vec<u8>,
}

pub struct EncryptedViewingKey {
    /// Public key used to verify the decrypted old viewing secret.
    pub viewing_pubkey: TaggedPubkey,
    /// AES-256-GCM encryption of the old viewing secret under a key derived
    /// from the shared viewing secret: ciphertext, 16-byte tag and 16-byte salt.
    pub ciphertext: Vec<u8>,
}

/// A public key with its scheme: a tag byte, then the key bytes. The tag fixes
/// the key length and the lengths of the secrets and ciphertexts that go with
/// it. Viewing key schemes: X25519, ML-KEM-768, ML-KEM-1024. A signer's `kem_pubkey`
/// is always ML-KEM-1024.
pub struct TaggedPubkey(Vec<u8>);
```

| Viewing key | Size                                              |
| ----------- | ------------------------------------------------- |
| X25519      | 176 + 3217 · N + 97 · H1 + 1665 · H2 + 1281 · H3  |
| ML-KEM-1024 | 1712 + 3249 · N + 97 · H1 + 1665 · H2 + 1281 · H3 |

`N` is the number of signers, `H1` the number of old X25519 viewing keys, `H2` the number of old ML-KEM-1024 viewing keys and `H3` the number of old ML-KEM-768 viewing keys.

## Limitations

1. Added signers receive the full key history and can view every earlier balance.
2. Membership is public: the signers are listed in the Squads settings.
3. A signer's `kem_pubkey` is fixed when the signer is added. A rotation copies it, and approvers reject a rotation that changes it. Changing it means removing the signer and adding it again.
4. A replaced record's rent goes to the vault, not back to whoever paid for the upload.
5. The shared viewing key is X25519 for now. ML-KEM shared viewing keys, rotated in later, need registry support.
