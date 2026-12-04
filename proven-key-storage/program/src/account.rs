//! Record account of a vault, its three states and the one write path. Both
//! instructions load through here, the PDA and state checks have one home.

use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{rent::Rent, Sysvar},
    AccountView, Address, ProgramResult, Resize,
};
use pinocchio_system::instructions::{Allocate, Assign, Transfer};
use proven_key_storage_interface::{
    error::StorageError, record::KeyRecord, wallet::Wallet, Discriminator, PREFIX, RECORD_SEED,
    TOMBSTONE,
};

/// Record account states. `load` refuses every other owner and data pair.
pub enum State {
    Empty,
    Live,
    Closed,
}

/// Checked state of the record PDA and its canonical bump.
pub struct Record {
    pub state: State,
    pub bump: u8,
}

impl Record {
    /// The address of `record` must be the PDA of `vault`, and its owner and
    /// data must match one of the three states.
    pub fn load(
        record: &AccountView,
        vault: &Address,
        program_id: &Address,
    ) -> Result<Self, ProgramError> {
        let (address, bump) =
            Address::find_program_address(&[RECORD_SEED, vault.as_ref()], program_id);
        if record.address() != &address {
            return Err(StorageError::InvalidRecordAccount.into());
        }
        let data = record.try_borrow()?;
        let state = match (record.owned_by(program_id), &data[..]) {
            (false, []) => State::Empty,
            (true, [live, stored_bump, ..])
                if *live == Discriminator::Live as u8 && *stored_bump == bump =>
            {
                State::Live
            }
            (true, [closed, ..]) if *closed == Discriminator::Closed as u8 => State::Closed,
            _ => return Err(StorageError::InvalidRecordAccount.into()),
        };
        Ok(Self { state, bump })
    }

    /// The key record in the `data` of a live record account.
    pub fn stored(data: &[u8]) -> Result<KeyRecord<'_>, StorageError> {
        let bytes = data
            .get(PREFIX..)
            .ok_or(StorageError::InvalidRecordAccount)?;
        KeyRecord::parse(bytes).map_err(|_| StorageError::InvalidRecordAccount)
    }

    /// Funds, sizes and writes the record account. The caller verifies the
    /// proof first. Only a create writes `wallet`.
    pub fn store(
        &self,
        record: &mut AccountView,
        payer: &AccountView,
        vault: &Address,
        program_id: &Address,
        wallet: &Wallet,
        bytes: &[u8],
    ) -> ProgramResult {
        // 1. Top up to the rent of the new size. A shrink moves no lamports.
        let space = PREFIX + bytes.len();
        let rent = Rent::get()?.try_minimum_balance(space)?;
        let top_up = rent.saturating_sub(record.lamports());
        if top_up > 0 {
            Transfer {
                from: payer,
                to: record,
                lamports: top_up,
            }
            .invoke()?;
        }
        // 2. Size the account. A create signs as the PDA, a rotation resizes.
        match self.state {
            // Allocate and Assign succeed on a prefunded address, CreateAccount
            // does not.
            State::Empty => {
                let bump = [self.bump];
                let seeds = [
                    Seed::from(RECORD_SEED),
                    Seed::from(vault.as_ref()),
                    Seed::from(&bump),
                ];
                let signer = [Signer::from(&seeds)];
                Allocate {
                    account: record,
                    space: space as u64,
                }
                .invoke_signed(&signer)?;
                Assign {
                    account: record,
                    owner: program_id,
                }
                .invoke_signed(&signer)?;
            }
            State::Live => record.resize(space)?,
            State::Closed => return Err(StorageError::RecordClosed.into()),
        }
        // 3. Write the prefix and the record bytes.
        let mut data = record.try_borrow_mut()?;
        data[0] = Discriminator::Live as u8;
        data[1] = self.bump;
        if matches!(self.state, State::Empty) {
            data[TOMBSTONE..PREFIX].copy_from_slice(&wallet.to_bytes());
        }
        data[PREFIX..].copy_from_slice(bytes);
        Ok(())
    }
}
