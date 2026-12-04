//! Binding of a record to its Squads wallet. The settings account follows
//! `vault_record` when the kind byte of the instruction names a program.

use pinocchio::{error::ProgramError, AccountView, Address};
use proven_key_storage_interface::{
    error::StorageError,
    record::Entry,
    wallet::{SquadsProgram, Wallet},
};

/// Wallet the instruction names, with the settings account of a Squads wallet.
pub enum Claim<'a> {
    None,
    Squads {
        program: SquadsProgram,
        settings: &'a AccountView,
    },
}

impl<'a> Claim<'a> {
    /// Takes the settings account off `tail` for a Squads `kind`. Returns the
    /// user records after it.
    pub fn split(
        kind: u8,
        tail: &'a [AccountView],
    ) -> Result<(Self, &'a [AccountView]), StorageError> {
        match (SquadsProgram::from_kind(kind)?, tail) {
            (None, user_records) => Ok((Self::None, user_records)),
            (Some(program), [settings, user_records @ ..]) => {
                Ok((Self::Squads { program, settings }, user_records))
            }
            (Some(_), []) => Err(StorageError::WalletMismatch),
        }
    }

    pub fn wallet(&self) -> Wallet {
        match self {
            Self::None => Wallet::None,
            Self::Squads { program, settings } => Wallet::Squads {
                program: *program,
                settings: *settings.address(),
            },
        }
    }

    /// A Squads program signs as `vault` only for the settings account at the
    /// address in the vault seeds.
    pub fn check_vault(&self, vault: &Address) -> Result<(), StorageError> {
        match self {
            Self::Squads { program, settings } if &program.vault(settings.address()) != vault => {
                Err(StorageError::WalletMismatch)
            }
            _ => Ok(()),
        }
    }

    /// Refuses a record with no entry for a signer of the settings account
    /// that can vote. `entries` are ascending by holder.
    pub fn check_members(&self, entries: &[Entry]) -> Result<(), ProgramError> {
        let Self::Squads { program, settings } = self else {
            return Ok(());
        };
        // 1. Only the wallet program writes the data of an account it owns.
        if !settings.owned_by(program.id()) {
            return Err(StorageError::WalletMismatch.into());
        }
        let data = settings.try_borrow()?;
        let signers = program.signers(&data).ok_or(StorageError::WalletMismatch)?;
        // 2. Each signer that can vote is the holder of one entry.
        signers
            .iter()
            .filter(|signer| signer.votes())
            .all(|signer| {
                entries
                    .binary_search_by(|entry| entry.holder.cmp(&signer.key))
                    .is_ok()
            })
            .then_some(())
            .ok_or(StorageError::MemberMissing.into())
    }
}
