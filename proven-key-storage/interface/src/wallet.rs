//! Wallet of a record account and the Squads settings layouts of the member
//! check. Both programs keep the signer vector after one optional address.

use bytemuck::{Pod, Zeroable};
use solana_address::Address;

use crate::{error::StorageError, PREFIX, TOMBSTONE};

/// Wallet behind a vault, fixed at the create. `None` has no member check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wallet {
    None,
    Squads {
        program: SquadsProgram,
        settings: Address,
    },
}

/// The discriminant is the kind byte, `0` is the kind of `Wallet::None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SquadsProgram {
    SmartAccount = 1,
    V4 = 2,
}

/// One element of the signer vector in a settings account of both programs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct SquadsSigner {
    pub key: [u8; 32],
    pub permissions: u8,
}

impl Wallet {
    /// Kind byte, then the settings address or zeros.
    pub const LEN: usize = 1 + size_of::<Address>();

    pub const fn kind(&self) -> u8 {
        match self {
            Self::None => 0,
            Self::Squads { program, .. } => *program as u8,
        }
    }

    pub const fn settings(&self) -> Option<&Address> {
        match self {
            Self::None => None,
            Self::Squads { settings, .. } => Some(settings),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut bytes = [0; Self::LEN];
        bytes[0] = self.kind();
        if let Some(settings) = self.settings() {
            bytes[1..].copy_from_slice(settings.as_ref());
        }
        bytes
    }

    /// The wallet in the `data` of a live record account. `publish` checks a
    /// record against it, and a reader learns from it what `publish` checked.
    pub fn stored(data: &[u8]) -> Result<Self, StorageError> {
        data.get(TOMBSTONE..PREFIX)
            .and_then(|bytes| Self::from_bytes(bytes.try_into().ok()?).ok())
            .ok_or(StorageError::InvalidRecordAccount)
    }

    /// Refuses an unknown kind, and `None` with a settings address.
    pub fn from_bytes(bytes: &[u8; Self::LEN]) -> Result<Self, StorageError> {
        let [kind, settings @ ..] = bytes;
        match SquadsProgram::from_kind(*kind)? {
            Some(program) => Ok(Self::Squads {
                program,
                settings: (*settings).into(),
            }),
            None if settings == &[0; 32] => Ok(Self::None),
            None => Err(StorageError::WalletMismatch),
        }
    }
}

impl SquadsProgram {
    /// `None` for the kind byte of `Wallet::None`.
    pub const fn from_kind(kind: u8) -> Result<Option<Self>, StorageError> {
        match kind {
            0 => Ok(None),
            1 => Ok(Some(Self::SmartAccount)),
            2 => Ok(Some(Self::V4)),
            _ => Err(StorageError::WalletMismatch),
        }
    }

    pub const fn id(self) -> &'static Address {
        &self.layout().id
    }

    /// Vault index 0 of `settings`, at the canonical bump.
    pub fn vault(self, settings: &Address) -> Address {
        let layout = self.layout();
        let [prefix, suffix] = layout.vault_seeds;
        Address::find_program_address(&[prefix, settings.as_ref(), suffix, &[0]], &layout.id).0
    }

    /// Signer vector in the `data` of a settings account. `None` for another
    /// account type and for data shorter than the vector it counts.
    pub fn signers(self, data: &[u8]) -> Option<&[SquadsSigner]> {
        let layout = self.layout();
        let rest = data
            .strip_prefix(&layout.discriminator)?
            .get(layout.fixed_len..)?;
        let (option_tag, rest) = rest.split_first()?;
        let rest = match option_tag {
            0 => rest,
            1 => rest.get(size_of::<Address>()..)?,
            _ => return None,
        };
        let (count, rest) = rest.get(layout.count_skip..)?.split_first_chunk::<4>()?;
        let signers_len = usize::try_from(u32::from_le_bytes(*count))
            .ok()?
            .checked_mul(size_of::<SquadsSigner>())?;
        rest.get(..signers_len).map(bytemuck::cast_slice)
    }

    const fn layout(self) -> &'static Layout {
        match self {
            Self::SmartAccount => &SMART_ACCOUNT,
            Self::V4 => &V4,
        }
    }
}

impl SquadsSigner {
    /// Vote bit of the permission mask, the same in both programs.
    pub const VOTE: u8 = 2;

    pub const fn votes(&self) -> bool {
        self.permissions & Self::VOTE != 0
    }
}

/// Settings account of one program.
struct Layout {
    id: Address,
    discriminator: [u8; 8],
    /// Bytes from the discriminator to the tag of the optional address.
    fixed_len: usize,
    /// Bytes from the optional address to the signer count.
    count_skip: usize,
    /// Seeds ahead of and after the settings address, the vault index follows.
    vault_seeds: [&'static [u8]; 2],
}

/// Authority, threshold, time lock and the two transaction indexes.
const COMMON_LEN: usize = 32 + 2 + 4 + 8 + 8;

static SMART_ACCOUNT: Layout = Layout {
    id: solana_address::address!("SMRTzfY6DfH5ik3TKiyLFfXexV8uSG3d2UksSCYdunG"),
    discriminator: [223, 179, 163, 190, 177, 224, 67, 173],
    fixed_len: 16 + COMMON_LEN,
    count_skip: 8 + 1,
    vault_seeds: [b"smart_account", b"smart_account"],
};

static V4: Layout = Layout {
    id: solana_address::address!("SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf"),
    discriminator: [224, 116, 121, 186, 68, 161, 79, 236],
    fixed_len: 32 + COMMON_LEN,
    count_skip: 1,
    vault_seeds: [b"multisig", b"vault"],
};

#[cfg(test)]
mod tests {
    extern crate std;

    use std::{vec, vec::Vec};

    use solana_address::address;

    use super::*;

    /// Account data of a settings account read from devnet.
    struct Dump {
        program: SquadsProgram,
        settings: Address,
        vault: Address,
        signers: Vec<Address>,
        votes: Vec<bool>,
        data: Vec<u8>,
    }

    /// The signers follow the optional address, absent in the first account
    /// and present in the second.
    fn dumps() -> [Dump; 2] {
        let data = |hex_data: &str| hex::decode(hex_data).unwrap();
        [
            Dump {
                program: SquadsProgram::V4,
                settings: address!("4eQ8e77FH6vgw1QPJhGSXUQPMEnDAtF49Z9eENd3pDNM"),
                vault: address!("9Tj7wTDStggfA6JKHZnKMkCyxMrHAkWm4HbZm4fbZJD9"),
                signers: vec![
                    address!("8PPjhw8zwmoUM5MywGDMuBkrGqWex6X9SJfodZiFSd4j"),
                    address!("FVeb2zmZRekRRP6rbddLJUv5nd7JENRrtByP8mLmDNWH"),
                ],
                // The second member initiates and does not vote.
                votes: vec![true, false],
                data: data(concat!(
                    "e07479ba44a14fece12288de87c0b7db6505d3b955713fba11df249ee20a5dea",
                    "789962d829231d5c000000000000000000000000000000000000000000000000",
                    "00000000000000000100000000000200000000000000000000000000000000fb",
                    "020000006dbe4b57b8cd96a62d206eb72af67ad1735a2d453c40abc62a0cde5a",
                    "3f52ed5007d75a6110351928a4e807faae64185b34d377b711c4460df97cb9dd",
                    "1646768096010000000000000000000000000000000000000000000000000000",
                    "000000000000",
                )),
            },
            Dump {
                program: SquadsProgram::SmartAccount,
                settings: address!("BLCLYfsk3k896e2pZZUvv72hGb3tGRVkXtZu56bcbMX7"),
                vault: address!("9xV9gCVqNnRfFCnzaoNemCv64qKr8wQiBTBZkcfyFXmC"),
                signers: vec![
                    address!("6uhdGshwfoNQFxfJ5LAG7WNEhrWGttkmCncvwzyV3GZ5"),
                    address!("Eivf93eNp8um243NCJJu5Uk6pAvosiCY3ijwLZsQzKnS"),
                    address!("GfNBPFxQJ9j7dTtZbmKCkGX3KSoGVd353TnWds4sEsaw"),
                ],
                votes: vec![true; 3],
                data: data(concat!(
                    "dfb3a3beb1e043ad602209000000000000000000000000000000000000000000",
                    "0000000000000000000000000000000000000000000000000200000000000000",
                    "0000000000000000000000000000010000000000000000000000000000000000",
                    "0000000000000000000000000000000000000000000000fe0300000057ca926e",
                    "8f67f1232f684a3fd5871dae138e3ed13156a137a4a0234fc1a253b007cbe569",
                    "fcf0673d7566213530261d673b01949a5610dd63ec2ec7111765ffbceb07e8b3",
                    "5264801d6d7385b428ed03968cd7f87f9e624edcb9037cb93808e9ac54400700",
                    "01000000000000000000",
                )),
            },
        ]
    }

    fn signer_keys(program: SquadsProgram, data: &[u8]) -> Option<Vec<Address>> {
        let signers = program.signers(data)?;
        Some(signers.iter().map(|signer| signer.key.into()).collect())
    }

    #[test]
    fn reads_the_signers_and_the_vault_of_each_devnet_account() {
        for dump in dumps() {
            assert_eq!(
                signer_keys(dump.program, &dump.data),
                Some(dump.signers.clone())
            );
            let signers = dump.program.signers(&dump.data).unwrap();
            let votes: Vec<bool> = signers.iter().map(SquadsSigner::votes).collect();
            assert_eq!(votes, dump.votes);
            assert_eq!(dump.program.vault(&dump.settings), dump.vault);
        }
    }

    #[test]
    fn refuses_another_layout_and_each_cut_ahead_of_the_last_signer() {
        let [v4, smart_account] = dumps();
        assert_eq!(signer_keys(SquadsProgram::SmartAccount, &v4.data), None);
        assert_eq!(signer_keys(SquadsProgram::V4, &smart_account.data), None);
        for dump in [v4, smart_account] {
            // The last signer ends where the last key starts plus one element.
            let last = dump.signers.last().unwrap().as_ref();
            let start = dump.data.windows(32).position(|window| window == last);
            let end = start.unwrap() + size_of::<SquadsSigner>();
            assert!(signer_keys(dump.program, &dump.data[..end]).is_some());
            for length in 0..end {
                assert_eq!(signer_keys(dump.program, &dump.data[..length]), None);
            }
            // A count past the data and an unknown option tag refuse.
            let count = end - dump.signers.len() * size_of::<SquadsSigner>() - 4;
            for value in [dump.signers.len() as u32 + 1, u32::MAX] {
                let mut counted = dump.data[..end].to_vec();
                counted[count..count + 4].copy_from_slice(&value.to_le_bytes());
                assert_eq!(signer_keys(dump.program, &counted), None);
            }
            let mut tagged = dump.data.clone();
            tagged[8 + dump.program.layout().fixed_len] = 2;
            assert_eq!(signer_keys(dump.program, &tagged), None);
        }
    }

    #[test]
    fn wallet_bytes_round_trip_and_refuse_each_other_encoding() {
        let settings = Address::new_from_array([9; 32]);
        for wallet in [
            Wallet::None,
            Wallet::Squads {
                program: SquadsProgram::SmartAccount,
                settings,
            },
            Wallet::Squads {
                program: SquadsProgram::V4,
                settings,
            },
        ] {
            assert_eq!(Wallet::from_bytes(&wallet.to_bytes()), Ok(wallet));
        }
        let mut unknown = [0; Wallet::LEN];
        unknown[0] = 3;
        let mut none_with_settings = [0; Wallet::LEN];
        none_with_settings[Wallet::LEN - 1] = 1;
        for bytes in [unknown, none_with_settings] {
            assert_eq!(
                Wallet::from_bytes(&bytes),
                Err(StorageError::WalletMismatch)
            );
        }
    }
}
