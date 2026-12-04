//! The `publish` instruction. Checks the uploaded record against the signed
//! hash, the stored record, the user registry and the proof, then writes it.

use groth16_solana::{
    decompression::{decompress_g1, decompress_g2},
    groth16::Groth16Verifier,
};
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use proven_key_storage_interface::{
    error::StorageError, record::KeyRecord, statement::public_input, verifying_key::VERIFYINGKEY,
    wallet::Wallet, Proof, PROOF_LEN, RECORD_HEADER,
};
use solana_sha256_hasher::hash;

use crate::{
    account::{Record, State},
    registry::{check_entries, check_vault},
    wallet::Claim,
};

/// The proof check runs last, an earlier refusal needs no valid proof.
pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    // 1. Accounts and data shape. The data is exactly the hash, the proof and
    // the wallet kind. A Squads kind has a settings account ahead of the rest.
    let [payer, vault, record, upload, system_program, vault_record, tail @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (record_hash, rest) = data
        .split_first_chunk::<32>()
        .ok_or(ProgramError::InvalidInstructionData)?;
    let (proof, [kind]) = rest
        .split_first_chunk::<PROOF_LEN>()
        .ok_or(ProgramError::InvalidInstructionData)?
    else {
        return Err(ProgramError::InvalidInstructionData);
    };
    let (claim, user_records) = Claim::split(*kind, tail)?;
    if !payer.is_signer() || !vault.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !payer.is_writable() || !record.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    if system_program.address() != &pinocchio_system::ID {
        return Err(ProgramError::IncorrectProgramId);
    }

    // 2. `record` is the PDA of the vault in a known state.
    let stored = Record::load(record, vault.address(), program_id)?;
    // 3. The vault signed `record_hash`, the upload must match it.
    let upload = upload.try_borrow()?;
    let bytes = upload
        .get(RECORD_HEADER..)
        .ok_or(StorageError::RecordHashMismatch)?;
    if &hash(bytes).to_bytes() != record_hash {
        return Err(StorageError::RecordHashMismatch.into());
    }
    // 4. The layout holds and the record names the signing vault.
    let new = KeyRecord::parse(bytes)?;
    if &new.header.vault != vault.address().as_array() {
        return Err(StorageError::MalformedKeyRecord.into());
    }
    // 5. A create starts at epoch 0 with the wallet of the vault. A rotation
    // extends the stored record under the stored wallet. A close is final.
    let wallet = claim.wallet();
    match stored.state {
        State::Empty if new.header.epoch() == 0 => claim.check_vault(vault.address())?,
        State::Empty => return Err(StorageError::EpochMismatch.into()),
        State::Live => {
            let data = record.try_borrow()?;
            check_rotation(&Record::stored(&data)?, &new)?;
            if Wallet::stored(&data)? != wallet {
                return Err(StorageError::WalletMismatch.into());
            }
        }
        State::Closed => return Err(StorageError::RecordClosed.into()),
    }
    // 6. Each signer of a Squads wallet that can vote holds an entry.
    claim.check_members(new.entries)?;
    // 7. Each entry lists the registered viewing key of its holder, and the
    // record lists the registered keys of the vault.
    check_entries(new.entries, user_records)?;
    check_vault(new.header, vault_record)?;
    // 8. Verify the proof, then write.
    verify(proof, &new)?;
    stored.store(record, payer, vault.address(), program_id, &wallet, bytes)
}

/// The new record extends the stored one by one epoch and one old key, keeps
/// the nullifier key, and returns to no earlier shared key.
fn check_rotation(current: &KeyRecord, new: &KeyRecord) -> Result<(), StorageError> {
    // 1. One epoch forward. `checked_add` refuses a wrap at the last epoch.
    let (last, earlier) = new
        .old_keys
        .split_last()
        .ok_or(StorageError::EpochMismatch)?;
    if current.header.epoch().checked_add(1) != Some(new.header.epoch()) {
        return Err(StorageError::EpochMismatch);
    }
    // 2. The nullifier key never changes.
    if current.header.nullifier_pubkey != new.header.nullifier_pubkey {
        return Err(StorageError::NullifierKeyChanged);
    }
    // 3. The earlier old keys stay byte for byte. The added one names the
    // replaced shared key and the ephemeral key of the new record.
    if bytemuck::cast_slice::<_, u8>(earlier) != bytemuck::cast_slice::<_, u8>(current.old_keys)
        || last.viewing_pubkey != current.header.shared_viewing_pubkey
        || last.ephemeral_pubkey != new.header.ephemeral_pubkey
    {
        return Err(StorageError::HistoryChanged);
    }
    // 4. The new shared key differs from every replaced key.
    if new
        .old_keys
        .iter()
        .any(|old_key| old_key.viewing_pubkey == new.header.shared_viewing_pubkey)
    {
        return Err(StorageError::SharedKeyReused);
    }
    Ok(())
}

/// The public input comes from the record bytes, never from the caller.
/// Every failure, a malformed point included, is `InvalidProof`.
fn verify(proof: &[u8; PROOF_LEN], record: &KeyRecord) -> Result<(), StorageError> {
    fn invalid<E>(_: E) -> StorageError {
        StorageError::InvalidProof
    }
    let proof: &Proof = bytemuck::cast_ref(proof);
    let public_inputs = [public_input(record).map_err(invalid)?];
    Groth16Verifier::new_with_commitment(
        &decompress_g1(&proof.a).map_err(invalid)?,
        &decompress_g2(&proof.b).map_err(invalid)?,
        &decompress_g1(&proof.c).map_err(invalid)?,
        &decompress_g1(&proof.commitment).map_err(invalid)?,
        &decompress_g1(&proof.proof_of_knowledge).map_err(invalid)?,
        &public_inputs,
        &VERIFYINGKEY,
    )
    .and_then(|mut verifier| verifier.verify())
    .map_err(invalid)
}
