//! Reference encryptor, the source of the shared test vectors. It takes the
//! ephemeral secret from the caller to make a record deterministic. A
//! production client draws that secret itself.

use proven_key_storage_interface::{
    record::{Entry, Header, KeyRecord, OldKey, PublicKey},
    statement::pack_be,
    MAX_HOLDERS,
};
use spr_hasher::{Hasher, HasherError, Poseidon};
use spr_keypair::{symmetric_apply, KeypairError, NullifierKey, X25519Keypair, X25519Pubkey};

use crate::Secrets;

/// Domain tag of the agreement hash.
const AGREEMENT_TAG: u32 = u32::from_be_bytes(*b"CT_S");
// Key schedule labels. They keep the key streams of one agreement apart.
pub const ENTRY_LABEL: &[u8; 10] = b"TSPP/sk/vk";
pub const NULLIFIER_LABEL: &[u8; 10] = b"TSPP/sk/nk";
pub const OLD_KEY_LABEL: &[u8; 10] = b"TSPP/sk/ok";

#[derive(Debug, thiserror::Error)]
pub enum EncryptError {
    #[error(transparent)]
    Keypair(#[from] KeypairError),
    #[error(transparent)]
    Poseidon(#[from] HasherError),
    #[error("holder or old key count is outside the record format")]
    Shape,
}

pub struct Holder {
    pub address: [u8; 32],
    pub viewing_pubkey: X25519Pubkey,
}

/// Inputs of the agreement hash, unchecked. A test builds one from a key or an
/// X25519 result `encrypt` refuses.
pub struct Channel<'a> {
    pub dh: &'a [u8; 32],
    pub ephemeral_pubkey: &'a PublicKey,
    pub recipient_pubkey: &'a PublicKey,
}

impl Channel<'_> {
    /// Derives the key stream from the agreement hash and the label and applies
    /// it in place. Encrypting and opening are the same call.
    pub fn apply(&self, label: &[u8; 10], data: &mut [u8]) -> Result<(), EncryptError> {
        // The tag is one field element, each byte string packs to lo then hi.
        let mut tag = [0; 32];
        tag[28..].copy_from_slice(&AGREEMENT_TAG.to_be_bytes());
        let [dh_lo, dh_hi] = pack_be::<32, 2>(self.dh);
        let [ephemeral_lo, ephemeral_hi] = pack_be::<33, 2>(self.ephemeral_pubkey);
        let [recipient_lo, recipient_hi] = pack_be::<33, 2>(self.recipient_pubkey);
        let agreement = Poseidon::hashv(&[
            &tag,
            &dh_lo,
            &dh_hi,
            &ephemeral_lo,
            &ephemeral_hi,
            &recipient_lo,
            &recipient_hi,
        ])?;
        Ok(symmetric_apply(&agreement, label, data)?)
    }
}

/// Encrypts `plaintext` in place. Fails on a recipient key of low order.
pub fn encrypt(
    ephemeral: &X25519Keypair,
    recipient: &X25519Pubkey,
    label: &[u8; 10],
    plaintext: &mut [u8],
) -> Result<(), EncryptError> {
    Channel {
        dh: &*ephemeral.ecdh(recipient)?,
        ephemeral_pubkey: ephemeral.pubkey().as_bytes(),
        recipient_pubkey: recipient.as_bytes(),
    }
    .apply(label, plaintext)
}

/// Record bytes of one epoch. With `previous` it is a rotation and appends
/// one old key. The secrets are not checked against `previous`.
pub fn encrypt_record(
    vault: [u8; 32],
    holders: &[Holder],
    secrets: &Secrets,
    previous: Option<&KeyRecord>,
) -> Result<Vec<u8>, EncryptError> {
    // 1. The record format holds 1 to `MAX_HOLDERS` entries.
    if !(1..=MAX_HOLDERS).contains(&holders.len()) {
        return Err(EncryptError::Shape);
    }
    // 2. One ephemeral key serves every ciphertext of the record.
    let ephemeral = X25519Keypair::from_bytes(&secrets.ephemeral);
    let shared = X25519Keypair::from_bytes(&secrets.viewing).pubkey();

    // 3. The nullifier public key is Poseidon of the secret as a field element.
    let nullifier_pubkey = NullifierKey::from_secret(secrets.nullifier).pubkey()?;

    // 4. Copy the earlier old keys, then encrypt the previous secret to the new
    // shared key.
    let mut old_keys = previous.map_or(Vec::new(), |previous| previous.old_keys.to_vec());
    if let Some(previous) = previous {
        old_keys.push(OldKey {
            viewing_pubkey: previous.header.shared_viewing_pubkey,
            ephemeral_pubkey: *ephemeral.pubkey().as_bytes(),
            ciphertext: encrypted(&ephemeral, &shared, OLD_KEY_LABEL, secrets.previous)?,
        });
    }
    // 5. Entries in ascending holder order, the decoder refuses any other.
    let mut holders: Vec<&Holder> = holders.iter().collect();
    holders.sort_by_key(|holder| holder.address);
    let entries = holders
        .into_iter()
        .map(|holder| {
            Ok(Entry {
                holder: holder.address,
                viewing_pubkey: *holder.viewing_pubkey.as_bytes(),
                ciphertext: encrypted(
                    &ephemeral,
                    &holder.viewing_pubkey,
                    ENTRY_LABEL,
                    secrets.viewing,
                )?,
            })
        })
        .collect::<Result<Vec<_>, EncryptError>>()?;

    // 6. Header, entries and old keys are the record bytes, in that order.
    let header = Header {
        vault,
        shared_viewing_pubkey: *shared.as_bytes(),
        ephemeral_pubkey: *ephemeral.pubkey().as_bytes(),
        nullifier_pubkey,
        nullifier_ciphertext: encrypted(&ephemeral, &shared, NULLIFIER_LABEL, secrets.nullifier)?,
        entry_count: u8::try_from(entries.len()).map_err(|_| EncryptError::Shape)?,
        epoch: u16::try_from(old_keys.len())
            .map_err(|_| EncryptError::Shape)?
            .to_le_bytes(),
    };
    Ok([
        bytemuck::bytes_of(&header),
        bytemuck::cast_slice(&entries),
        bytemuck::cast_slice(&old_keys),
    ]
    .concat())
}

/// `encrypt` by value.
fn encrypted<const N: usize>(
    ephemeral: &X25519Keypair,
    recipient: &X25519Pubkey,
    label: &[u8; 10],
    mut plaintext: [u8; N],
) -> Result<[u8; N], EncryptError> {
    encrypt(ephemeral, recipient, label, &mut plaintext).map(|()| plaintext)
}
