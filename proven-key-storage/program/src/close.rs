//! The `close` instruction. Leaves a tombstone of two bytes at the PDA, and a
//! closed record account never accepts `publish` again.

use pinocchio::{
    error::ProgramError,
    sysvars::{rent::Rent, Sysvar},
    AccountView, Address, ProgramResult, Resize,
};
use proven_key_storage_interface::{error::StorageError, Discriminator, TOMBSTONE};

use crate::account::{Record, State};

/// `recipient` gets the lamports above the rent of the tombstone.
pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    // 1. The data is the approved epoch, the vault signs, record and
    // recipient are writable.
    let [vault, record, recipient, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let approved = u16::from_le_bytes(
        data.try_into()
            .map_err(|_| ProgramError::InvalidInstructionData)?,
    );
    if !vault.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !record.is_writable() || !recipient.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    // 2. Only a live record closes, and never into itself.
    match Record::load(record, vault.address(), program_id)?.state {
        State::Live if record.address() != recipient.address() => {}
        State::Closed => return Err(StorageError::RecordClosed.into()),
        State::Live | State::Empty => return Err(StorageError::InvalidRecordAccount.into()),
    }
    // 3. A close the vault signed for an earlier epoch never closes a later
    // record.
    if Record::stored(&record.try_borrow()?)?.header.epoch() != approved {
        return Err(StorageError::EpochMismatch.into());
    }

    // 4. Shrink to the tombstone and mark it closed. The bump stays.
    record.resize(TOMBSTONE)?;
    record.try_borrow_mut()?[0] = Discriminator::Closed as u8;
    // 5. Keep the rent of the tombstone, move the rest to the recipient.
    let kept = Rent::get()?.try_minimum_balance(TOMBSTONE)?;
    let excess = record.lamports().saturating_sub(kept);
    record.set_lamports(record.lamports() - excess);
    recipient.set_lamports(
        recipient
            .lamports()
            .checked_add(excess)
            .ok_or(ProgramError::ArithmeticOverflow)?,
    );
    Ok(())
}
