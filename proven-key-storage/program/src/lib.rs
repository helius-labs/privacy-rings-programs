//! The storage program. The entry point dispatches on the tag byte. Each
//! instruction and the record account states have one module.

mod account;
mod close;
mod publish;
mod registry;
mod wallet;

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use proven_key_storage_interface::Tag;

#[cfg(feature = "bpf-entrypoint")]
pinocchio::entrypoint!(process_instruction);

/// Each handler gets the data after the tag and checks its exact length.
pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    let (tag, data) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    match Tag::try_from(*tag)? {
        Tag::Publish => publish::process(program_id, accounts, data),
        Tag::Close => close::process(program_id, accounts, data),
    }
}
