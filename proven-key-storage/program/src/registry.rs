//! Binding of a record to the SPR user registry. The registry holds the keys of
//! a holder and of a vault at a PDA of its address.

use pinocchio::{error::ProgramError, AccountView, Address};
use proven_key_storage_interface::{
    error::StorageError,
    record::{Entry, Header},
};
use spr_user_registry_interface::{UserRecord, USER_RECORD_SEED, USER_REGISTRY_PROGRAM_ID};

const REGISTRY: Address = Address::new_from_array(USER_REGISTRY_PROGRAM_ID);

/// Pairs the entries with the leading `user_records` in entry order. A holder
/// with another key in its entry cannot open the record.
pub fn check_entries(entries: &[Entry], user_records: &[AccountView]) -> Result<(), ProgramError> {
    user_records
        .get(..entries.len())
        .ok_or(ProgramError::NotEnoughAccountKeys)?
        .iter()
        .zip(entries)
        .try_for_each(|(user_record, entry)| {
            registered(&entry.holder, user_record)
                .is_some_and(|user_record| user_record.viewing_pubkey == entry.viewing_pubkey)
                .then_some(())
                .ok_or(StorageError::ViewingKeyMismatch.into())
        })
}

/// A reader refuses a record with keys other than the registered keys of its
/// vault, and the registry never replaces a nullifier key.
pub fn check_vault(header: &Header, account: &AccountView) -> Result<(), StorageError> {
    registered(&header.vault, account)
        .is_some_and(|user_record| {
            user_record.viewing_pubkey == header.shared_viewing_pubkey
                && user_record.nullifier_pubkey == header.nullifier_pubkey
        })
        .then_some(())
        .ok_or(StorageError::RegistryMismatch)
}

/// The registry entry of `owner` in `account`, `None` for any other account.
fn registered(owner: &[u8; 32], account: &AccountView) -> Option<UserRecord> {
    // 1. Only the registry writes the data of an account it owns.
    if !account.owned_by(&REGISTRY) {
        return None;
    }
    let user_record = UserRecord::try_from_account_data(&account.try_borrow().ok()?).ok()?;
    // 2. The stored bump gives the PDA of the owner with no bump search. An
    // account at another address belongs to another owner.
    let seeds = [USER_RECORD_SEED, owner, &[user_record.bump]];
    let address = Address::create_program_address(&seeds, &REGISTRY).ok()?;
    (account.address() == &address).then_some(user_record)
}
