//! Lifecycle of the storage program in LiteSVM. Loads the program binary of
//! `just build`. Every accepted proof is real, and a zero proof marks a
//! refusal ahead of the proof check.

use std::mem::offset_of;

use litesvm::LiteSVM;
use pinocchio::error::ProgramError;
use proven_key_storage_interface::{
    error::StorageError,
    instruction::{record_address, Close, Publish},
    record::{Entry, Header, KeyRecord, OldKey, Stored},
    wallet::{SquadsProgram, Wallet},
    Discriminator, ID, MAX_HOLDERS, PREFIX, PROOF_LEN, RECORD_HEADER, TOMBSTONE,
};
use proven_key_storage_prover::{
    encrypt::{encrypt_record, Holder},
    prove, Secrets,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{error::InstructionError, Instruction};
use solana_keypair::Keypair;
use solana_message::{v1, VersionedMessage};
use solana_sha256_hasher::hash;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;
use spr_keypair::X25519Keypair;
use spr_user_registry_interface::{
    user_record_pda, user_registry_program_id, MergeEncryptionScheme, UserRecord,
};

const SOL: u64 = 1_000_000_000;
/// The maximum of one transaction, for each limit.
const COMPUTE_UNIT_LIMIT: u32 = 1_400_000;
const LOADED_ACCOUNTS_DATA_SIZE_LIMIT: u32 = 64 * 1024 * 1024;
/// Squads permission mask of initiate, vote and execute.
const EVERY_PERMISSION: u8 = 7;

/// RFC 7748 clamped secret from one seed byte.
fn clamped(seed: u8) -> [u8; 32] {
    let mut secret = [seed; 32];
    secret[0] &= 248;
    secret[31] = secret[31] & 127 | 64;
    secret
}

fn holders(count: u8) -> Vec<Holder> {
    (0..count)
        .map(|index| Holder {
            address: [index + 1; 32],
            viewing_pubkey: X25519Keypair::from_bytes(&clamped(100 + index)).pubkey(),
        })
        .collect()
}

/// Fixed secrets from seed bytes. A create passes its own seed as `previous`.
fn secrets(viewing: u8, previous: u8) -> Secrets {
    Secrets {
        viewing: clamped(viewing),
        ephemeral: clamped(viewing + 40),
        nullifier: [7; 31],
        previous: clamped(previous),
    }
}

/// Registry address of each entry holder, in entry order. A record with no
/// valid layout gets none, the program refuses it ahead of the registry.
fn user_records(record: &[u8]) -> Vec<Address> {
    let entries = KeyRecord::parse(record).map_or(&[][..], |record| record.entries);
    entries
        .iter()
        .map(|entry| user_record_pda(&entry.holder.into()).0)
        .collect()
}

/// Registry entry of `owner` as `register` leaves it.
fn user_record(owner: Address, viewing_pubkey: [u8; 33], nullifier_pubkey: [u8; 32]) -> UserRecord {
    UserRecord {
        owner,
        bump: user_record_pda(&owner).1,
        nullifier_pubkey,
        viewing_pubkey,
        merge_encryption: MergeEncryptionScheme::Disabled,
    }
}

/// Registry entry of the vault with the keys of `header`.
fn vault_entry(header: &Header) -> UserRecord {
    user_record(
        header.vault.into(),
        header.shared_viewing_pubkey,
        header.nullifier_pubkey,
    )
}

struct Chain {
    svm: LiteSVM,
    payer: Keypair,
    vault: Keypair,
}

impl Chain {
    fn new() -> Self {
        Self::with(LiteSVM::new())
    }

    fn with(mut svm: LiteSVM) -> Self {
        let program = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../target/deploy/proven_key_storage.so"
        );
        svm.add_program_from_file(ID, program)
            .expect("built program");
        let (payer, vault) = (Keypair::new(), Keypair::new());
        svm.airdrop(&payer.pubkey(), 10 * SOL).unwrap();
        let mut chain = Self { svm, payer, vault };
        for holder in holders(MAX_HOLDERS as u8) {
            chain.register(&holder, user_registry_program_id());
        }
        chain
    }

    /// Registers `holder` with its viewing key under `program`.
    fn register(&mut self, holder: &Holder, program: Address) -> Address {
        let viewing_pubkey = *holder.viewing_pubkey.as_bytes();
        let user_record = user_record(holder.address.into(), viewing_pubkey, [0; 32]);
        self.set_user_record(user_record, program)
    }

    /// Writes `user_record` at the registry PDA of its owner, under `program`.
    /// Returns its address.
    fn set_user_record(&mut self, user_record: UserRecord, program: Address) -> Address {
        let address = user_record_pda(&user_record.owner).0;
        let mut data = vec![UserRecord::DISCRIMINATOR];
        borsh::to_writer(&mut data, &user_record).unwrap();
        let account = Account {
            lamports: SOL,
            data,
            owner: program,
            ..Account::default()
        };
        self.svm.set_account(address, account).unwrap();
        address
    }

    fn encrypt(&self, holder_count: u8, secrets: &Secrets, previous: Option<&[u8]>) -> Vec<u8> {
        let previous = previous.map(|bytes| KeyRecord::parse(bytes).unwrap());
        encrypt_record(
            self.vault.pubkey().to_bytes(),
            &holders(holder_count),
            secrets,
            previous.as_ref(),
        )
        .unwrap()
    }

    /// Puts the record behind a zeroed header at a fresh address. The program
    /// reads neither owner nor authority of an upload.
    fn upload(&mut self, record: &[u8]) -> Address {
        let upload = Address::new_unique();
        let mut data = vec![0; RECORD_HEADER];
        data.extend_from_slice(record);
        let account = Account {
            lamports: SOL,
            data,
            ..Account::default()
        };
        self.svm.set_account(upload, account).unwrap();
        upload
    }

    /// Writes a settings account of `program` at `address` under `owner`, with
    /// one of the first holders as the signer of each mask. V4 has no optional
    /// address.
    fn set_settings(
        &mut self,
        address: Address,
        owner: Address,
        program: SquadsProgram,
        masks: &[u8],
    ) {
        let (discriminator, count_offset) = match program {
            SquadsProgram::SmartAccount => ([223, 179, 163, 190, 177, 224, 67, 173], 120),
            SquadsProgram::V4 => ([224, 116, 121, 186, 68, 161, 79, 236], 96),
        };
        let mut data = discriminator.to_vec();
        data.resize(count_offset, 0);
        if program == SquadsProgram::SmartAccount {
            data[78] = 1;
        }
        let signer_count = masks.len() as u8;
        data.extend_from_slice(&u32::from(signer_count).to_le_bytes());
        for (holder, mask) in holders(signer_count).iter().zip(masks) {
            data.extend_from_slice(&holder.address);
            data.push(*mask);
        }
        let account = Account {
            lamports: SOL,
            data,
            owner,
            ..Account::default()
        };
        self.svm.set_account(address, account).unwrap();
    }

    /// One instruction in a version 1 message.
    fn message(&self, instruction: Instruction) -> VersionedMessage {
        let config = v1::TransactionConfig::empty()
            .with_compute_unit_limit(COMPUTE_UNIT_LIMIT)
            .with_loaded_accounts_data_size_limit(LOADED_ACCOUNTS_DATA_SIZE_LIMIT);
        let message = v1::Message::try_compile_with_config(
            &self.payer.pubkey(),
            &[instruction],
            self.svm.latest_blockhash(),
            config,
        )
        .expect("version 1 message");
        VersionedMessage::V1(message)
    }

    /// Sends one instruction in a version 1 transaction and returns the compute
    /// units or the instruction error. A new blockhash keeps a repeat distinct.
    fn send(
        &mut self,
        instruction: Instruction,
        signers: &[&Keypair],
    ) -> Result<u64, InstructionError> {
        let transaction = VersionedTransaction::try_new(self.message(instruction), signers)
            .expect("signed transaction");
        self.submit(transaction)
    }

    fn submit(&mut self, transaction: VersionedTransaction) -> Result<u64, InstructionError> {
        let sent = self.svm.send_transaction(transaction);
        self.svm.expire_blockhash();
        match sent {
            Ok(meta) => Ok(meta.compute_units_consumed),
            Err(failed) => match failed.err {
                TransactionError::InstructionError(_, error) => Err(error),
                other => panic!("{other:?}"),
            },
        }
    }

    /// Registers the keys of the record for its vault, then publishes.
    fn publish(&mut self, record: &[u8], proof: [u8; PROOF_LEN]) -> Result<u64, InstructionError> {
        if let Ok(record) = KeyRecord::parse(record) {
            self.set_user_record(vault_entry(record.header), user_registry_program_id());
        }
        self.publish_with(record, proof, &user_records(record))
    }

    /// `publish` with the caller's choice of holder registry accounts, and
    /// with the registry entry of the vault as the chain holds it.
    fn publish_with(
        &mut self,
        record: &[u8],
        proof: [u8; PROOF_LEN],
        user_records: &[Address],
    ) -> Result<u64, InstructionError> {
        let instruction = Publish {
            payer: self.payer.pubkey(),
            vault: self.vault.pubkey(),
            upload: self.upload(record),
            vault_record: user_record_pda(&self.vault.pubkey()).0,
            wallet: Wallet::None,
            record_hash: hash(record).to_bytes(),
            proof,
            user_records,
        }
        .instruction();
        let (payer, vault) = (self.payer.insecure_clone(), self.vault.insecure_clone());
        self.send(instruction, &[&payer, &vault])
    }

    fn close(&mut self, recipient: Address, epoch: u16) -> Result<u64, InstructionError> {
        self.close_with(recipient, &epoch.to_le_bytes())
    }

    /// `close` with the caller's choice of data after the tag.
    fn close_with(&mut self, recipient: Address, data: &[u8]) -> Result<u64, InstructionError> {
        let mut instruction = Close {
            vault: self.vault.pubkey(),
            recipient,
            epoch: 0,
        }
        .instruction();
        instruction.data.truncate(1);
        instruction.data.extend_from_slice(data);
        let (payer, vault) = (self.payer.insecure_clone(), self.vault.insecure_clone());
        self.send(instruction, &[&payer, &vault])
    }

    fn record(&self) -> Account {
        self.svm
            .get_account(&record_address(&self.vault.pubkey()).0)
            .unwrap()
    }
}

/// What a program reads from `account` at `address` as the record of `vault`, as
/// its holders and epoch.
fn stored(
    address: &Address,
    account: &Account,
    vault: &Address,
) -> Result<(Vec<[u8; 32]>, u16), StorageError> {
    let stored = Stored {
        address,
        owner: &account.owner,
        data: &account.data,
    };
    let record = stored.record(vault)?;
    let holders = record.entries.iter().map(|entry| entry.holder).collect();
    Ok((holders, record.header.epoch()))
}

fn refused(error: StorageError) -> Result<u64, InstructionError> {
    Err(InstructionError::Custom(error as u32))
}

#[test]
fn publishes_rotates_and_closes_with_every_refusal() {
    // 1. Encrypt and prove a create for three holders and a rotation to two.
    let mut chain = Chain::new();
    let vault = chain.vault.pubkey();
    let no_proof = [0; PROOF_LEN];
    let (first, second) = (secrets(10, 10), secrets(11, 10));
    let create = chain.encrypt(3, &first, None);
    let create_proof = prove(&create, &first).unwrap();
    let rotation = chain.encrypt(2, &second, Some(&create));
    let rotation_proof = prove(&rotation, &second).unwrap();

    // 2. Refusals on an empty record account. Only the last one reaches the
    // proof check.
    assert_eq!(
        chain.close(Address::new_unique(), 0),
        refused(StorageError::InvalidRecordAccount)
    );
    assert_eq!(
        chain.publish(&rotation, no_proof),
        refused(StorageError::EpochMismatch)
    );
    assert_eq!(
        chain.publish(&create[..create.len() - 1], no_proof),
        refused(StorageError::MalformedKeyRecord)
    );
    let short = Publish {
        payer: chain.payer.pubkey(),
        vault,
        upload: Address::new_unique(),
        vault_record: user_record_pda(&vault).0,
        wallet: Wallet::None,
        record_hash: hash(&[]).to_bytes(),
        proof: no_proof,
        user_records: &[],
    }
    .instruction();
    let (payer, vault_signer) = (chain.payer.insecure_clone(), chain.vault.insecure_clone());
    assert_eq!(
        chain.send(short, &[&payer, &vault_signer]),
        refused(StorageError::RecordHashMismatch)
    );
    let mut foreign = create.clone();
    foreign[0] ^= 1;
    assert_eq!(
        chain.publish(&foreign, no_proof),
        refused(StorageError::MalformedKeyRecord)
    );
    let mut unsorted = create.clone();
    unsorted[164..164 + 32].copy_from_slice(&[0xff; 32]);
    assert_eq!(
        chain.publish(&unsorted, no_proof),
        refused(StorageError::MalformedKeyRecord)
    );
    assert_eq!(
        chain.publish(&create, rotation_proof),
        refused(StorageError::InvalidProof)
    );

    // 3. Refusals of the hash, the record address, a read-only record and a
    // missing vault signature.
    let mut wrong_hash = Publish {
        payer: chain.payer.pubkey(),
        vault,
        upload: chain.upload(&create),
        vault_record: user_record_pda(&vault).0,
        wallet: Wallet::None,
        record_hash: [0; 32],
        proof: create_proof,
        user_records: &user_records(&create),
    }
    .instruction();
    let (payer, vault_signer) = (chain.payer.insecure_clone(), chain.vault.insecure_clone());
    assert_eq!(
        chain.send(wrong_hash.clone(), &[&payer, &vault_signer]),
        refused(StorageError::RecordHashMismatch)
    );
    wrong_hash.accounts[2].pubkey = Address::new_unique();
    assert_eq!(
        chain.send(wrong_hash.clone(), &[&payer, &vault_signer]),
        refused(StorageError::InvalidRecordAccount)
    );
    let mut read_only = wrong_hash.clone();
    read_only.accounts[2].is_writable = false;
    assert_eq!(
        chain.send(read_only, &[&payer, &vault_signer]),
        Err(InstructionError::InvalidArgument)
    );
    wrong_hash.accounts[1].is_signer = false;
    assert_eq!(
        chain.send(wrong_hash, &[&payer]),
        Err(InstructionError::MissingRequiredSignature)
    );

    // 4. Create. Lamports sent to the address beforehand do not block it.
    let prefunded = Account {
        lamports: 1,
        ..Account::default()
    };
    chain
        .svm
        .set_account(record_address(&vault).0, prefunded)
        .unwrap();
    let create_units = chain.publish(&create, create_proof).unwrap();
    assert_eq!(chain.record().data[PREFIX..], create[..]);
    assert_eq!(chain.record().data[0], Discriminator::Live as u8);
    assert_eq!(
        chain.record().data[TOMBSTONE..PREFIX],
        Wallet::None.to_bytes()
    );

    // 5. Refusals of a rotation against the live record. Only the last one
    // reaches the proof check.
    assert_eq!(
        chain.publish(&create, create_proof),
        refused(StorageError::EpochMismatch)
    );
    let other_nullifier = Secrets {
        nullifier: [8; 31],
        ..secrets(11, 10)
    };
    let record = chain.encrypt(2, &other_nullifier, Some(&create));
    assert_eq!(
        chain.publish(&record, no_proof),
        refused(StorageError::NullifierKeyChanged)
    );
    let mut altered = rotation.clone();
    let last = altered.len() - 1;
    altered[last - 97] ^= 1;
    assert_eq!(
        chain.publish(&altered, no_proof),
        refused(StorageError::HistoryChanged)
    );
    let unchanged = chain.encrypt(
        2,
        &Secrets {
            ephemeral: clamped(60),
            ..secrets(10, 10)
        },
        Some(&create),
    );
    assert_eq!(
        chain.publish(&unchanged, no_proof),
        refused(StorageError::SharedKeyReused)
    );
    assert_eq!(
        chain.publish(&rotation, create_proof),
        refused(StorageError::InvalidProof)
    );

    // 6. Rotate.
    let rotation_units = chain.publish(&rotation, rotation_proof).unwrap();
    assert_eq!(chain.record().data[PREFIX..], rotation[..]);

    // 7. A reading program gets the live record of its vault and no other.
    let (record, bump) = record_address(&vault);
    let live = chain.record();
    let mut listed: Vec<_> = holders(2).iter().map(|holder| holder.address).collect();
    listed.sort_unstable();
    assert_eq!(stored(&record, &live, &vault), Ok((listed, 1)));
    let invalid = Err(StorageError::InvalidRecordAccount);
    assert_eq!(stored(&record, &live, &Address::new_unique()), invalid);
    let foreign = Account {
        owner: Address::new_unique(),
        ..live.clone()
    };
    assert_eq!(stored(&record, &foreign, &vault), invalid);
    let mut unknown = live.data.clone();
    unknown[0] = 0;
    let trailing = [&live.data[..], &[0]].concat();
    let cuts =
        [0, 1, TOMBSTONE, PREFIX, live.data.len() - 1].map(|length| live.data[..length].to_vec());
    for data in cuts.into_iter().chain([trailing, unknown]) {
        let hostile = Account {
            data,
            ..live.clone()
        };
        assert_eq!(stored(&record, &hostile, &vault), invalid);
    }
    println!("publish compute units: create {create_units}, rotation {rotation_units}");

    // 8. Close. A close signed for the epoch before the rotation refuses. A
    // closed record account refuses both instructions and a read.
    assert_eq!(
        chain.close(record, 1),
        refused(StorageError::InvalidRecordAccount)
    );
    let recipient = Address::new_unique();
    let live = chain.record();
    for data in [&[][..], &[1], &[1, 0, 0]] {
        assert_eq!(
            chain.close_with(recipient, data),
            Err(InstructionError::InvalidInstructionData)
        );
        assert_eq!(chain.record(), live);
    }
    for other in [0, 2, 1u16.swap_bytes()] {
        assert_eq!(
            chain.close(recipient, other),
            refused(StorageError::EpochMismatch)
        );
        assert_eq!(chain.record(), live);
    }
    chain.close(recipient, 1).unwrap();
    assert_eq!(chain.record().data, [Discriminator::Closed as u8, bump]);
    assert!(chain.svm.get_account(&recipient).unwrap().lamports > 0);
    assert_eq!(
        chain.close(recipient, 1),
        refused(StorageError::RecordClosed)
    );
    assert_eq!(
        chain.publish(&create, create_proof),
        refused(StorageError::RecordClosed)
    );
    let closed = chain.record();
    assert_eq!(
        stored(&record, &closed, &vault),
        Err(StorageError::RecordClosed)
    );
    assert_eq!(stored(&record, &closed, &Address::new_unique()), invalid);
    assert_eq!(stored(&Address::new_unique(), &closed, &vault), invalid);
    let foreign_closed = Account {
        owner: Address::new_unique(),
        ..closed.clone()
    };
    assert_eq!(stored(&record, &foreign_closed, &vault), invalid);
    for data in [
        vec![Discriminator::Closed as u8],
        vec![Discriminator::Closed as u8, bump.wrapping_add(1)],
        vec![Discriminator::Closed as u8, bump, 0],
    ] {
        let hostile = Account {
            data,
            ..closed.clone()
        };
        assert_eq!(stored(&record, &hostile, &vault), invalid);
    }
}

#[test]
fn vault_pays_as_payer() {
    let mut chain = Chain::new();
    chain.svm.airdrop(&chain.vault.pubkey(), SOL).unwrap();
    let secrets = secrets(10, 10);
    let record = chain.encrypt(1, &secrets, None);
    let vault = chain.vault.insecure_clone();
    let header = KeyRecord::parse(&record).unwrap().header;
    let instruction = Publish {
        payer: vault.pubkey(),
        vault: vault.pubkey(),
        upload: chain.upload(&record),
        vault_record: chain.set_user_record(vault_entry(header), user_registry_program_id()),
        wallet: Wallet::None,
        record_hash: hash(&record).to_bytes(),
        proof: prove(&record, &secrets).unwrap(),
        user_records: &user_records(&record),
    }
    .instruction();
    let payer = chain.payer.insecure_clone();
    chain.send(instruction, &[&payer, &vault]).unwrap();
    assert_eq!(chain.record().data[PREFIX..], record[..]);
}

#[test]
fn refuses_an_entry_key_that_the_registry_does_not_hold_for_its_holder() {
    // 1. Mallory encrypts a create that lists the second holder under the key
    // registered for Mallory, and proves it.
    let mut chain = Chain::new();
    let mismatch = refused(StorageError::ViewingKeyMismatch);
    let secrets = secrets(10, 10);
    let mut listed = holders(3);
    let mallory = holders(4).pop().unwrap();
    listed[1].viewing_pubkey = mallory.viewing_pubkey;
    let vault = chain.vault.pubkey().to_bytes();
    let record = encrypt_record(vault, &listed, &secrets, None).unwrap();
    let proof = prove(&record, &secrets).unwrap();
    assert_eq!(chain.publish(&record, proof), mismatch);

    // 2. The registry account of Mallory in the slot of the second holder
    // carries the listed key at another address. One account short refuses.
    let accounts = user_records(&record);
    let mut swapped = accounts.clone();
    swapped[1] = user_record_pda(&mallory.address.into()).0;
    assert_eq!(chain.publish_with(&record, proof, &swapped), mismatch);
    assert_eq!(
        chain.publish_with(&record, proof, &accounts[..2]),
        Err(u64::from(ProgramError::NotEnoughAccountKeys).into())
    );

    // 3. The listed key at the address of the second holder refuses under
    // another program, with no account, and with altered registry data.
    let registered = chain.register(&listed[1], Address::new_unique());
    assert_eq!(chain.publish(&record, proof), mismatch);
    chain
        .svm
        .set_account(registered, Account::default())
        .unwrap();
    assert_eq!(chain.publish(&record, proof), mismatch);
    chain.register(&listed[1], user_registry_program_id());
    let valid = chain.svm.get_account(&registered).unwrap();
    let bump = UserRecord::DISCRIMINATOR_LEN + size_of::<Address>();
    let mut other_bump = valid.data.clone();
    other_bump[bump] ^= 1;
    let mut other_discriminator = valid.data.clone();
    other_discriminator[0] ^= 1;
    let short = valid.data[..valid.data.len() - 1].to_vec();
    for data in [other_bump, other_discriminator, short] {
        let hostile = Account {
            data,
            ..valid.clone()
        };
        chain.svm.set_account(registered, hostile).unwrap();
        assert_eq!(chain.publish(&record, proof), mismatch);
    }

    // 4. The record publishes once the registry holds the listed key for the
    // second holder. The proof was valid in each refusal.
    chain.svm.set_account(registered, valid).unwrap();
    chain.publish(&record, proof).unwrap();
    assert_eq!(chain.record().data[PREFIX..], record[..]);
}

#[test]
fn checks_the_last_entry_and_publishes_for_the_holder_limit() {
    let secrets = secrets(10, 10);
    for holder_count in [3, MAX_HOLDERS as u8] {
        let mut chain = Chain::new();
        let record = chain.encrypt(holder_count, &secrets, None);
        let proof = prove(&record, &secrets).unwrap();
        let mut repeated = user_records(&record);
        repeated[usize::from(holder_count) - 1] = repeated[0];
        assert_eq!(
            chain.publish_with(&record, proof, &repeated),
            refused(StorageError::ViewingKeyMismatch)
        );
        chain.publish(&record, proof).unwrap();
        assert_eq!(chain.record().data[PREFIX..], record[..]);
    }
}

#[test]
fn refuses_record_keys_that_the_registry_does_not_hold_for_the_vault() {
    // 1. A create with a real proof and the registry entry it names.
    let mut chain = Chain::new();
    let mismatch = refused(StorageError::RegistryMismatch);
    let secrets = secrets(10, 10);
    let record = chain.encrypt(3, &secrets, None);
    let proof = prove(&record, &secrets).unwrap();
    let accounts = user_records(&record);
    let registry = user_registry_program_id();
    let entry = vault_entry(KeyRecord::parse(&record).unwrap().header);

    // 2. An entry with another nullifier key, with another viewing key and
    // under another program refuses, and so does no entry.
    let mut other_nullifier = entry.clone();
    other_nullifier.nullifier_pubkey[0] ^= 1;
    let mut other_viewing = entry.clone();
    other_viewing.viewing_pubkey[32] ^= 1;
    for (user_record, program) in [
        (other_nullifier, registry),
        (other_viewing, registry),
        (entry.clone(), Address::new_unique()),
    ] {
        chain.set_user_record(user_record, program);
        assert_eq!(chain.publish_with(&record, proof, &accounts), mismatch);
    }
    let vault_record = user_record_pda(&chain.vault.pubkey()).0;
    chain
        .svm
        .set_account(vault_record, Account::default())
        .unwrap();
    assert_eq!(chain.publish_with(&record, proof, &accounts), mismatch);

    // 3. Mallory registers the keys of the record under its own address. Its
    // registry account in the place of the vault's refuses, and so does a
    // `publish` with no registry account.
    let mallory = user_record(
        Address::new_unique(),
        entry.viewing_pubkey,
        entry.nullifier_pubkey,
    );
    let mut instruction = Publish {
        payer: chain.payer.pubkey(),
        vault: chain.vault.pubkey(),
        upload: chain.upload(&record),
        vault_record: chain.set_user_record(mallory, registry),
        wallet: Wallet::None,
        record_hash: hash(&record).to_bytes(),
        proof,
        user_records: &accounts,
    }
    .instruction();
    let (payer, vault) = (chain.payer.insecure_clone(), chain.vault.insecure_clone());
    assert_eq!(chain.send(instruction.clone(), &[&payer, &vault]), mismatch);
    instruction.accounts.truncate(5);
    assert_eq!(
        chain.send(instruction, &[&payer, &vault]),
        Err(u64::from(ProgramError::NotEnoughAccountKeys).into())
    );

    // 4. The record publishes once the registry holds its keys for the vault.
    chain.set_user_record(entry, registry);
    chain.publish_with(&record, proof, &accounts).unwrap();
    assert_eq!(chain.record().data[PREFIX..], record[..]);
}

#[test]
fn keeps_each_earlier_old_key_at_a_second_rotation() {
    // 1. Publish epochs 0 and 1, then encrypt and prove epoch 2.
    let mut chain = Chain::new();
    let epochs = [secrets(10, 10), secrets(11, 10), secrets(12, 11)];
    let mut records: Vec<Vec<u8>> = Vec::new();
    for secrets in &epochs[..2] {
        let record = chain.encrypt(2, secrets, records.last().map(Vec::as_slice));
        chain
            .publish(&record, prove(&record, secrets).unwrap())
            .unwrap();
        records.push(record);
    }
    let record = chain.encrypt(2, &epochs[2], records.last().map(Vec::as_slice));
    let proof = prove(&record, &epochs[2]).unwrap();

    // 2. One changed bit in each field of the earlier old key, and in the
    // ephemeral key of the newest old key, refuses.
    let earlier = size_of::<Header>() + 2 * size_of::<Entry>();
    let newest = earlier + size_of::<OldKey>();
    for offset in [
        earlier + offset_of!(OldKey, viewing_pubkey),
        earlier + offset_of!(OldKey, ephemeral_pubkey),
        earlier + offset_of!(OldKey, ciphertext),
        newest + offset_of!(OldKey, ephemeral_pubkey),
    ] {
        let mut altered = record.clone();
        altered[offset] ^= 1;
        assert_eq!(
            chain.publish(&altered, [0; PROOF_LEN]),
            refused(StorageError::HistoryChanged)
        );
    }

    // 3. Epoch 2 under the shared viewing key of epoch 0 refuses.
    let reused = chain.encrypt(2, &secrets(10, 11), records.last().map(Vec::as_slice));
    assert_eq!(
        chain.publish(&reused, [0; PROOF_LEN]),
        refused(StorageError::SharedKeyReused)
    );

    // 4. The unchanged epoch 2 publishes.
    chain.publish(&record, proof).unwrap();
    assert_eq!(chain.record().data[PREFIX..], record[..]);
}

/// A Squads wallet forged in LiteSVM. Its vault is a PDA with no key pair, the
/// chain verifies no signature and reads the signer flags of the message.
struct Squads {
    chain: Chain,
    program: SquadsProgram,
    settings: Address,
    vault: Address,
}

impl Squads {
    /// The first `signer_count` holders sign for the wallet, each with every
    /// permission.
    fn new(program: SquadsProgram, signer_count: u8) -> Self {
        let settings = Address::new_unique();
        let mut squads = Self {
            chain: Chain::with(LiteSVM::new().with_sigverify(false)),
            program,
            settings,
            vault: program.vault(&settings),
        };
        squads.set_signers(&vec![EVERY_PERMISSION; signer_count.into()]);
        squads
    }

    fn wallet(&self) -> Wallet {
        Wallet::Squads {
            program: self.program,
            settings: self.settings,
        }
    }

    fn set_signers(&mut self, masks: &[u8]) {
        let (settings, program) = (self.settings, self.program);
        self.chain
            .set_settings(settings, *program.id(), program, masks);
    }

    fn encrypt(&self, holder_count: u8, secrets: &Secrets, previous: Option<&[u8]>) -> Vec<u8> {
        let previous = previous.map(|bytes| KeyRecord::parse(bytes).unwrap());
        let holders = holders(holder_count);
        encrypt_record(self.vault.to_bytes(), &holders, secrets, previous.as_ref()).unwrap()
    }

    /// Registers the keys of the record for the vault and builds its `publish`
    /// under `wallet`.
    fn instruction(
        &mut self,
        wallet: Wallet,
        record: &[u8],
        proof: [u8; PROOF_LEN],
    ) -> Instruction {
        let header = KeyRecord::parse(record).unwrap().header;
        let registry = user_registry_program_id();
        Publish {
            payer: self.chain.payer.pubkey(),
            vault: self.vault,
            upload: self.chain.upload(record),
            vault_record: self.chain.set_user_record(vault_entry(header), registry),
            wallet,
            record_hash: hash(record).to_bytes(),
            proof,
            user_records: &user_records(record),
        }
        .instruction()
    }

    fn send(&mut self, instruction: Instruction) -> Result<u64, InstructionError> {
        let message = self.chain.message(instruction);
        let signers = usize::from(message.header().num_required_signatures);
        self.chain.submit(VersionedTransaction {
            signatures: vec![Default::default(); signers],
            message,
        })
    }

    fn publish_as(
        &mut self,
        wallet: Wallet,
        record: &[u8],
        proof: [u8; PROOF_LEN],
    ) -> Result<u64, InstructionError> {
        let instruction = self.instruction(wallet, record, proof);
        self.send(instruction)
    }

    fn publish(&mut self, record: &[u8], proof: [u8; PROOF_LEN]) -> Result<u64, InstructionError> {
        self.publish_as(self.wallet(), record, proof)
    }

    /// `publish` under each wrong wallet. The record and the proof are valid
    /// under the wallet of the vault.
    fn refuses_each_other_wallet(&mut self, record: &[u8], proof: [u8; PROOF_LEN], signers: u8) {
        let masks = &vec![EVERY_PERMISSION; signers.into()][..];
        let mismatch = refused(StorageError::WalletMismatch);
        let (program, settings) = (self.program, self.settings);
        // 1. Another program owns the settings account, and its data ends
        // inside the last signer.
        self.chain
            .set_settings(settings, Address::new_unique(), program, masks);
        assert_eq!(self.publish(record, proof), mismatch);
        self.set_signers(masks);
        let mut cut = self.chain.svm.get_account(&settings).unwrap();
        cut.data.pop();
        self.chain.svm.set_account(settings, cut).unwrap();
        assert_eq!(self.publish(record, proof), mismatch);
        self.set_signers(masks);
        // 2. A settings account of another wallet with the same signers, and
        // the settings account under the kind of the other program.
        let foreign = Address::new_unique();
        self.chain
            .set_settings(foreign, *program.id(), program, masks);
        let other_program = match program {
            SquadsProgram::SmartAccount => SquadsProgram::V4,
            SquadsProgram::V4 => SquadsProgram::SmartAccount,
        };
        for (program, settings) in [(program, foreign), (other_program, settings)] {
            let wallet = Wallet::Squads { program, settings };
            assert_eq!(self.publish_as(wallet, record, proof), mismatch);
        }
        // 3. No settings account, with and without the user records, and an
        // unknown kind. Data with no kind is not `publish` data.
        let instruction = self.instruction(self.wallet(), record, proof);
        let mut missing = instruction.clone();
        missing.accounts.remove(6);
        assert_eq!(self.send(missing.clone()), mismatch);
        missing.accounts.truncate(6);
        assert_eq!(self.send(missing), mismatch);
        let mut unknown = instruction.clone();
        *unknown.data.last_mut().unwrap() = 3;
        assert_eq!(self.send(unknown), mismatch);
        let mut short = instruction;
        short.data.pop();
        assert_eq!(
            self.send(short),
            Err(InstructionError::InvalidInstructionData)
        );
    }

    fn record(&self) -> Account {
        let record = record_address(&self.vault).0;
        self.chain.svm.get_account(&record).unwrap()
    }
}

fn record_lists_each_signer_of_the_wallet(program: SquadsProgram) {
    // 1. A wallet of three signers. Encrypt and prove a create for them, a
    // rotation to two holders and a rotation to four.
    let mut squads = Squads::new(program, 3);
    let epochs = [secrets(10, 10), secrets(11, 10), secrets(12, 11)];
    let create = squads.encrypt(3, &epochs[0], None);
    let create_proof = prove(&create, &epochs[0]).unwrap();
    let rotation = squads.encrypt(2, &epochs[1], Some(&create));
    let rotation_proof = prove(&rotation, &epochs[1]).unwrap();
    let extra = squads.encrypt(4, &epochs[2], Some(&rotation));
    let extra_proof = prove(&extra, &epochs[2]).unwrap();
    let missing = refused(StorageError::MemberMissing);

    // 2. A create with no entry for the third signer refuses ahead of the
    // proof check, and so does each wrong wallet.
    let short = squads.encrypt(2, &epochs[0], None);
    assert_eq!(squads.publish(&short, [0; PROOF_LEN]), missing);
    squads.refuses_each_other_wallet(&create, create_proof, 3);
    let record = record_address(&squads.vault).0;
    assert_eq!(squads.chain.svm.get_account(&record), None);

    // 3. The create publishes, and the record account keeps the wallet.
    let create_units = squads.publish(&create, create_proof).unwrap();
    let bump = record_address(&squads.vault).1;
    let prefix = [
        &[Discriminator::Live as u8, bump][..],
        &squads.wallet().to_bytes(),
    ]
    .concat();
    assert_eq!(squads.record().data, [&prefix[..], &create].concat());

    // 4. The rotation has no entry for the third signer and refuses. The
    // wallet then removes that signer.
    assert_eq!(squads.publish(&rotation, rotation_proof), missing);
    squads.set_signers(&[EVERY_PERMISSION; 2]);

    // 5. A rotation under no wallet and under each wrong wallet refuses.
    assert_eq!(
        squads.publish_as(Wallet::None, &rotation, rotation_proof),
        refused(StorageError::WalletMismatch)
    );
    squads.refuses_each_other_wallet(&rotation, rotation_proof, 2);
    assert_eq!(squads.record().data, [&prefix[..], &create].concat());

    // 6. The rotation publishes, and so does a record with two entries more
    // than the wallet has signers.
    squads.publish(&rotation, rotation_proof).unwrap();
    assert_eq!(squads.record().data, [&prefix[..], &rotation].concat());
    squads.publish(&extra, extra_proof).unwrap();
    assert_eq!(squads.record().data, [&prefix[..], &extra].concat());
    let mut listed: Vec<_> = holders(4).iter().map(|holder| holder.address).collect();
    listed.sort_unstable();
    assert_eq!(
        stored(&record, &squads.record(), &squads.vault),
        Ok((listed, 2))
    );
    println!("{program:?} publish compute units: create of 3 holders {create_units}");

    // 7. A close leaves the tombstone, and the record account stays closed.
    let close = Close {
        vault: squads.vault,
        recipient: Address::new_unique(),
        epoch: 2,
    };
    squads.send(close.instruction()).unwrap();
    assert_eq!(squads.record().data, [Discriminator::Closed as u8, bump]);
    assert_eq!(
        squads.publish(&create, create_proof),
        refused(StorageError::RecordClosed)
    );
}

#[test]
fn record_lists_each_signer_of_a_squads_smart_account() {
    record_lists_each_signer_of_the_wallet(SquadsProgram::SmartAccount);
}

#[test]
fn record_lists_each_signer_of_a_squads_v4_multisig() {
    record_lists_each_signer_of_the_wallet(SquadsProgram::V4);
}

#[test]
fn record_needs_an_entry_only_for_a_signer_that_can_vote() {
    let secrets = secrets(10, 10);
    let no_proof = [0; PROOF_LEN];
    for program in [SquadsProgram::SmartAccount, SquadsProgram::V4] {
        // 1. Three signers, and a record with no entry for the third.
        let mut squads = Squads::new(program, 3);
        let record = squads.encrypt(2, &secrets, None);
        let proof = prove(&record, &secrets).unwrap();

        // 2. The vote bit, alone or among other bits, needs the entry.
        for mask in [2, 3, 6, EVERY_PERMISSION] {
            squads.set_signers(&[EVERY_PERMISSION, EVERY_PERMISSION, mask]);
            assert_eq!(
                squads.publish(&record, no_proof),
                refused(StorageError::MemberMissing),
                "{mask}"
            );
        }

        // 3. A mask with no vote bit passes the member check, and the publish
        // goes on to the proof check.
        for mask in [0, 1, 4, 5] {
            squads.set_signers(&[EVERY_PERMISSION, EVERY_PERMISSION, mask]);
            assert_eq!(
                squads.publish(&record, no_proof),
                refused(StorageError::InvalidProof),
                "{mask}"
            );
        }

        // 4. A voter after a signer that cannot vote still needs its entry.
        squads.set_signers(&[5, EVERY_PERMISSION, 2]);
        assert_eq!(
            squads.publish(&record, proof),
            refused(StorageError::MemberMissing)
        );

        // 5. The record publishes with a third signer that cannot vote.
        squads.set_signers(&[EVERY_PERMISSION, EVERY_PERMISSION, 5]);
        squads.publish(&record, proof).unwrap();
        assert_eq!(squads.record().data[PREFIX..], record[..]);
    }
}

#[test]
fn publishes_for_the_holder_limit_behind_each_squads_program() {
    let secrets = secrets(10, 10);
    let limit = MAX_HOLDERS as u8;
    for program in [SquadsProgram::SmartAccount, SquadsProgram::V4] {
        let mut squads = Squads::new(program, limit);
        let record = squads.encrypt(limit, &secrets, None);
        let proof = prove(&record, &secrets).unwrap();
        let units = squads.publish(&record, proof).unwrap();
        assert_eq!(squads.record().data[PREFIX..], record[..]);
        println!("{program:?} publish compute units: create of {limit} holders {units}");
    }
}

#[test]
fn record_with_no_wallet_keeps_its_kind_and_reads_no_settings_account() {
    // 1. A create under no wallet, and a rotation to one holder.
    let mut chain = Chain::new();
    let vault = chain.vault.pubkey();
    let (first, second) = (secrets(10, 10), secrets(11, 10));
    let create = chain.encrypt(1, &first, None);
    chain
        .publish(&create, prove(&create, &first).unwrap())
        .unwrap();
    let rotation = chain.encrypt(1, &second, Some(&create));
    let proof = prove(&rotation, &second).unwrap();
    chain.set_user_record(
        vault_entry(KeyRecord::parse(&rotation).unwrap().header),
        user_registry_program_id(),
    );

    // 2. A settings account with signers that have no entry. The rotation
    // under its wallet refuses, the record account has no wallet.
    let program = SquadsProgram::V4;
    let settings = Address::new_unique();
    chain.set_settings(settings, *program.id(), program, &[EVERY_PERMISSION; 3]);
    let under_wallet = Publish {
        payer: chain.payer.pubkey(),
        vault,
        upload: chain.upload(&rotation),
        vault_record: user_record_pda(&vault).0,
        wallet: Wallet::Squads { program, settings },
        record_hash: hash(&rotation).to_bytes(),
        proof,
        user_records: &user_records(&rotation),
    }
    .instruction();
    let (payer, vault_signer) = (chain.payer.insecure_clone(), chain.vault.insecure_clone());
    assert_eq!(
        chain.send(under_wallet, &[&payer, &vault_signer]),
        refused(StorageError::WalletMismatch)
    );

    // 3. The rotation under no wallet publishes with the settings account
    // after the user records.
    let accounts = [user_records(&rotation), vec![settings]].concat();
    chain.publish_with(&rotation, proof, &accounts).unwrap();
    assert_eq!(
        chain.record().data[TOMBSTONE..PREFIX],
        Wallet::None.to_bytes()
    );
    assert_eq!(chain.record().data[PREFIX..], rotation[..]);
}
