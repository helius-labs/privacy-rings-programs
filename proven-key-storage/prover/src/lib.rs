//! Host prover of the `publish` proof. Turns record bytes and their secrets
//! into a witness for the gnark circuit and returns the proof in instruction
//! wire order. A reference encryptor feeds the tests.

pub mod encrypt;

use proven_key_storage_interface::{
    error::StorageError,
    record::KeyRecord,
    statement::{pack_be, public_input},
    Proof, MAX_HOLDERS, PROOF_LEN,
};
use spr_gnark_ffi_prover::{decimal, ProofInputMap};
use std::{
    process::ExitCode,
    sync::{Mutex, PoisonError},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// `name` must equal the name the Go circuit registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitId {
    KeyRecord,
}

impl spr_gnark_ffi_prover::Circuit for CircuitId {
    const ALL: &'static [Self] = &[Self::KeyRecord];

    fn name(self) -> &'static str {
        "key_record"
    }
}

static PROVER: spr_gnark_ffi_prover::Prover<CircuitId> =
    spr_gnark_ffi_prover::prover!(concat!(env!("CARGO_MANIFEST_DIR"), "/build/gnark"));

/// The Go solver shares state between proofs, two at once fail at random.
static PROVE_LOCK: Mutex<()> = Mutex::new(());

/// Key setup of the circuit, the whole work of the setup binary.
pub fn setup() -> ExitCode {
    spr_gnark_ffi_prover::setup_cli::main(&PROVER)
}

#[derive(Debug, thiserror::Error)]
pub enum ProveError {
    #[error(transparent)]
    Record(#[from] StorageError),
    #[error("statement is not hashable")]
    Statement,
    #[error("secrets do not satisfy the statement of the record")]
    Witness,
    #[error(transparent)]
    Prover(#[from] spr_gnark_ffi_prover::Error),
}

/// Private inputs of the proof. At create `previous` equals `viewing`, the
/// circuit checks its canonical form with no switch.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Secrets {
    pub viewing: [u8; 32],
    pub ephemeral: [u8; 32],
    pub nullifier: [u8; 31],
    pub previous: [u8; 32],
}

/// Proof for `record` in the wire order of `Proof`. Every statement element
/// comes from the record bytes, and a secret that does not match them fails.
pub fn prove(record: &[u8], secrets: &Secrets) -> Result<[u8; PROOF_LEN], ProveError> {
    // 1. Decode with the decoder the program runs.
    let record = KeyRecord::parse(record)?;
    let header = record.header;
    // 2. Witness encoders. A byte string is one decimal per byte, a field
    // element is one decimal of its big-endian value.
    let bytes = |bytes: &[u8]| bytes.iter().map(u8::to_string).collect::<Vec<_>>();
    let fields = |fields: &[[u8; 32]]| fields.iter().map(decimal).collect::<Vec<_>>();
    // 3. Fill every circuit slot and hash the statement, as the program does.
    let viewing_pubkeys = (0..MAX_HOLDERS)
        .flat_map(|slot| record.slot(slot).viewing_pubkey)
        .map(|byte| byte.to_string())
        .collect();
    let statement = public_input(&record).map_err(|_| ProveError::Statement)?;

    // 4. Load the proving key ahead of the witness. A key error keeps its text.
    PROVER.preload(CircuitId::KeyRecord)?;
    // 5. Assign by circuit field name. The old key flag is set at a rotation.
    let mut inputs = ProofInputMap::from([
        ("Vault".into(), fields(&pack_be::<32, 2>(&header.vault))),
        ("Epoch".into(), vec![header.epoch().to_string()]),
        ("ViewingSecret".into(), bytes(&secrets.viewing)),
        ("EphemeralSecret".into(), bytes(&secrets.ephemeral)),
        (
            "NullifierSecret".into(),
            fields(&pack_be::<31, 1>(&secrets.nullifier)),
        ),
        ("PreviousSecret".into(), bytes(&secrets.previous)),
        (
            "OldKeyFlag".into(),
            vec![u8::from(header.epoch() > 0).to_string()],
        ),
        ("ViewingPubkeys".into(), viewing_pubkeys),
        ("PublicInputHash".into(), vec![decimal(&statement)]),
    ]);
    // 6. Prove, then wipe the witness strings.
    let proved = {
        let _guard = PROVE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        PROVER.prove(CircuitId::KeyRecord, &inputs)
    };
    inputs.values_mut().flatten().for_each(Zeroize::zeroize);
    // 7. Drop the Go error text, it carries witness values. Compress, and lay
    // the points out in wire order.
    let proof = proved.map_err(|_| ProveError::Witness)?.compress()?;
    let (commitment, proof_of_knowledge) = proof
        .commitment
        .ok_or(spr_gnark_ffi_prover::Error::MissingCommitment)?;

    Ok(bytemuck::cast(Proof {
        a: proof.proof_a,
        b: proof.proof_b,
        c: proof.proof_c,
        commitment,
        proof_of_knowledge,
    }))
}
