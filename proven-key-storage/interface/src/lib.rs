//! Wire contract of the storage program. Program, prover and tests share the
//! record layout, the statement, the errors and the builders here.
#![no_std]

pub mod error;
pub mod instruction;
pub mod record;
pub mod statement;
pub mod verifying_key;
pub mod wallet;

use solana_address::Address;

use crate::wallet::Wallet;

pub const ID: Address = solana_address::address!("9WThrbBCBw1Mu9Tmbp31xJ641cqfKhMGK6JF8ZrDzJqK");

pub const RECORD_SEED: &[u8] = b"record";
/// Discriminator and bump, the only data of a closed record account.
pub const TOMBSTONE: usize = 2;
/// Tombstone bytes and wallet ahead of the key record in a record account.
pub const PREFIX: usize = TOMBSTONE + Wallet::LEN;
/// Holder limit of a record, the entry slot count of the proof circuit.
pub const MAX_HOLDERS: usize = 17;
/// SPL Record account header ahead of the uploaded bytes.
pub const RECORD_HEADER: usize = 33;
pub const PROOF_LEN: usize = size_of::<Proof>();

/// `groth16-solana` compressed points, `a` negated.
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
#[repr(C)]
pub struct Proof {
    pub a: [u8; 32],
    pub b: [u8; 64],
    pub c: [u8; 32],
    pub commitment: [u8; 32],
    pub proof_of_knowledge: [u8; 32],
}

/// First byte of the record account data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Discriminator {
    Live = 1,
    Closed = 2,
}

/// First byte of the instruction data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Tag {
    Publish = 0,
    Close = 1,
}

impl TryFrom<u8> for Tag {
    type Error = solana_program_error::ProgramError;

    fn try_from(tag: u8) -> Result<Self, Self::Error> {
        match tag {
            0 => Ok(Self::Publish),
            1 => Ok(Self::Close),
            _ => Err(Self::Error::InvalidInstructionData),
        }
    }
}
