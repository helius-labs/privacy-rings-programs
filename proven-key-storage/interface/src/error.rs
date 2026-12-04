//! Refusals of the storage program. A client reads the discriminant as the
//! custom error code, the variant order is wire format.

use solana_program_error::ProgramError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[repr(u32)]
pub enum StorageError {
    #[error("record account is not the vault's PDA in a known state")]
    InvalidRecordAccount,
    #[error("record account is closed")]
    RecordClosed,
    #[error("upload bytes do not match the record hash")]
    RecordHashMismatch,
    #[error("upload bytes are not a key record of the vault")]
    MalformedKeyRecord,
    #[error("epoch does not fit the stored record")]
    EpochMismatch,
    #[error("nullifier public key differs from the stored one")]
    NullifierKeyChanged,
    #[error("old keys do not extend the stored history")]
    HistoryChanged,
    #[error("shared viewing public key was used before")]
    SharedKeyReused,
    #[error("proof does not verify")]
    InvalidProof,
    #[error("entry key is not the registered viewing public key of its holder")]
    ViewingKeyMismatch,
    #[error("record keys are not the registered keys of the vault")]
    RegistryMismatch,
    #[error("settings account is not the wallet of the record account")]
    WalletMismatch,
    #[error("a wallet signer that can vote has no entry in the record")]
    MemberMissing,
}

impl From<StorageError> for ProgramError {
    fn from(error: StorageError) -> Self {
        Self::Custom(error as u32)
    }
}
