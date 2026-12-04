//! Key record layout, its decoder and the checked read of a record account.
//! Each layout struct is `Pod` with alignment 1, a record is read in place.

use bytemuck::{Pod, Zeroable};
use solana_address::Address;

use crate::{
    error::StorageError, instruction::record_address, Discriminator, ID, MAX_HOLDERS, PREFIX,
};

/// `0x04 || u`, with `u` little-endian. The decoder does not validate it.
pub type PublicKey = [u8; 33];

/// Fixed prefix of a record. The entries follow, then the old keys, oldest
/// first.
#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct Header {
    pub vault: [u8; 32],
    pub shared_viewing_pubkey: PublicKey,
    pub ephemeral_pubkey: PublicKey,
    pub nullifier_pubkey: [u8; 32],
    pub nullifier_ciphertext: [u8; 31],
    pub entry_count: u8,
    /// Little-endian.
    pub epoch: [u8; 2],
}

impl Header {
    pub fn epoch(&self) -> u16 {
        u16::from_le_bytes(self.epoch)
    }
}

/// A holder and the shared viewing secret encrypted to its viewing public key.
#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct Entry {
    pub holder: [u8; 32],
    pub viewing_pubkey: PublicKey,
    pub ciphertext: [u8; 32],
}

/// An earlier shared viewing secret, encrypted to the shared key that replaced
/// it under the ephemeral key of that rotation.
#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct OldKey {
    pub viewing_pubkey: PublicKey,
    pub ephemeral_pubkey: PublicKey,
    pub ciphertext: [u8; 32],
}

/// Borrowed view of record bytes that passed `parse`.
#[derive(Clone, Copy)]
pub struct KeyRecord<'a> {
    pub header: &'a Header,
    pub entries: &'a [Entry],
    pub old_keys: &'a [OldKey],
}

impl<'a> KeyRecord<'a> {
    /// Layout check, the vault stays unchecked. Refuses a wrong length, a bad
    /// entry count, and holders not strictly ascending.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, StorageError> {
        let (header, body) = bytes
            .split_at_checked(size_of::<Header>())
            .ok_or(StorageError::MalformedKeyRecord)?;
        let header: &Header = bytemuck::from_bytes(header);
        // The header counts fix the body length, the casts below rely on it.
        let entries_len = usize::from(header.entry_count) * size_of::<Entry>();
        let old_keys_len = usize::from(header.epoch()) * size_of::<OldKey>();
        if !(1..=MAX_HOLDERS).contains(&usize::from(header.entry_count))
            || body.len() != entries_len + old_keys_len
        {
            return Err(StorageError::MalformedKeyRecord);
        }
        let (entries, old_keys) = body.split_at(entries_len);
        let entries: &[Entry] = bytemuck::cast_slice(entries);
        if !entries.is_sorted_by(|left, right| left.holder < right.holder) {
            return Err(StorageError::MalformedKeyRecord);
        }
        Ok(Self {
            header,
            entries,
            old_keys: bytemuck::cast_slice(old_keys),
        })
    }

    /// A slot past the last entry repeats it. `parse` leaves no record empty.
    pub fn slot(&self, slot: usize) -> &'a Entry {
        &self.entries[slot.min(self.entries.len() - 1)]
    }
}

/// `address` and `owner` must come from the runtime account.
pub struct Stored<'a> {
    pub address: &'a Address,
    pub owner: &'a Address,
    pub data: &'a [u8],
}

impl<'a> Stored<'a> {
    /// The live path derives no PDA, `publish` writes only to the PDA of
    /// `header.vault`.
    pub fn record(&self, vault: &Address) -> Result<KeyRecord<'a>, StorageError> {
        if self.owner != &ID {
            return Err(StorageError::InvalidRecordAccount);
        }
        match self.data {
            [live, ..] if *live == Discriminator::Live as u8 => self
                .data
                .get(PREFIX..)
                .and_then(|bytes| KeyRecord::parse(bytes).ok())
                .filter(|record| &record.header.vault == vault.as_array())
                .ok_or(StorageError::InvalidRecordAccount),
            [closed, stored_bump] if *closed == Discriminator::Closed as u8 => {
                let (expected, bump) = record_address(vault);
                if self.address == &expected && *stored_bump == bump {
                    Err(StorageError::RecordClosed)
                } else {
                    Err(StorageError::InvalidRecordAccount)
                }
            }
            _ => Err(StorageError::InvalidRecordAccount),
        }
    }
}
