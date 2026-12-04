//! Client builders of the two instructions. The account order and the data
//! layout must match the destructuring in the program.

use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

use crate::{wallet::Wallet, Tag, ID, PROOF_LEN, RECORD_SEED};

extern crate alloc;
use alloc::vec::Vec;

const SYSTEM_PROGRAM: Address = Address::new_from_array([0; 32]);

pub fn record_address(vault: &Address) -> (Address, u8) {
    Address::find_program_address(&[RECORD_SEED, vault.as_ref()], &ID)
}

/// `record_hash` is `sha256` of the upload data after `RECORD_HEADER`.
/// `vault_record` and `user_records` are user registry PDAs, of the vault and
/// of each holder in entry order.
pub struct Publish<'a> {
    pub payer: Address,
    pub vault: Address,
    pub upload: Address,
    pub vault_record: Address,
    /// Fixed at the create.
    pub wallet: Wallet,
    pub record_hash: [u8; 32],
    pub proof: [u8; PROOF_LEN],
    pub user_records: &'a [Address],
}

impl Publish<'_> {
    pub fn instruction(&self) -> Instruction {
        let mut data = Vec::with_capacity(1 + 32 + PROOF_LEN + 1);
        data.push(Tag::Publish as u8);
        data.extend_from_slice(&self.record_hash);
        data.extend_from_slice(&self.proof);
        data.push(self.wallet.kind());
        let tail = self.wallet.settings().into_iter().chain(self.user_records);
        Instruction {
            program_id: ID,
            accounts: [
                AccountMeta::new(self.payer, true),
                AccountMeta::new_readonly(self.vault, true),
                AccountMeta::new(record_address(&self.vault).0, false),
                AccountMeta::new_readonly(self.upload, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
                AccountMeta::new_readonly(self.vault_record, false),
            ]
            .into_iter()
            .chain(tail.map(|address| AccountMeta::new_readonly(*address, false)))
            .collect(),
            data,
        }
    }
}

/// `recipient` gets the lamports above the rent of the closed record. The
/// program closes only a record at `epoch`, the epoch the vault approved.
pub struct Close {
    pub vault: Address,
    pub recipient: Address,
    pub epoch: u16,
}

impl Close {
    pub fn instruction(&self) -> Instruction {
        let [low, high] = self.epoch.to_le_bytes();
        Instruction {
            program_id: ID,
            accounts: [
                AccountMeta::new_readonly(self.vault, true),
                AccountMeta::new(record_address(&self.vault).0, false),
                AccountMeta::new(self.recipient, false),
            ]
            .into(),
            data: [Tag::Close as u8, low, high].into(),
        }
    }
}
