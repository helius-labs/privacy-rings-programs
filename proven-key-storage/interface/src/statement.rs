//! Public input of the `publish` proof. Program and prover call the one
//! function here, and the circuit builds the same elements in the same order.

use solana_poseidon::{hashv, Endianness, Parameters, PoseidonSyscallError};

use crate::{record::KeyRecord, MAX_HOLDERS};

type Field = [u8; 32];

/// Bytes of one packed element. A 31 byte value is below the BN254 modulus.
const CHUNK: usize = 31;

/// Packs `bytes` into `K` big-endian elements of 31 bytes, each right-aligned
/// in its field. The circuit and the reference encryptor pack the same way.
pub fn pack_be<const N: usize, const K: usize>(bytes: &[u8; N]) -> [Field; K] {
    const { assert!(K == N.div_ceil(CHUNK)) };
    let mut elements = [Field::default(); K];
    for (element, chunk) in elements.iter_mut().zip(bytes.chunks(CHUNK)) {
        element[32 - chunk.len()..].copy_from_slice(chunk);
    }
    elements
}

/// Hash chain over the statement, the one public input of the proof.
/// Fails when `nullifier_pubkey` is not a field element.
pub fn public_input(record: &KeyRecord) -> Result<Field, PoseidonSyscallError> {
    let header = record.header;
    // 1. The epoch enters as an integer, never as its two record bytes.
    let mut epoch = Field::default();
    epoch[30..].copy_from_slice(&header.epoch().to_be_bytes());

    // 2. Vault, epoch and the two record keys. Each byte string packs to lo
    // then hi, 31 bytes and the rest.
    let head = pack_be::<32, 2>(&header.vault)
        .into_iter()
        .chain([epoch])
        .chain(pack_be::<33, 2>(&header.shared_viewing_pubkey))
        .chain(pack_be::<33, 2>(&header.ephemeral_pubkey));
    // 3. One key and one ciphertext per circuit slot.
    let slots = (0..MAX_HOLDERS).flat_map(|slot| {
        let entry = record.slot(slot);
        pack_be::<33, 2>(&entry.viewing_pubkey)
            .into_iter()
            .chain(pack_be::<32, 2>(&entry.ciphertext))
    });
    // 4. The newest old key, or four zero elements at create.
    let old_key = record
        .old_keys
        .last()
        .map_or([Field::default(); 4], |old_key| {
            let [key_lo, key_hi] = pack_be::<33, 2>(&old_key.viewing_pubkey);
            let [ciphertext_lo, ciphertext_hi] = pack_be::<32, 2>(&old_key.ciphertext);
            [key_lo, key_hi, ciphertext_lo, ciphertext_hi]
        });
    // 5. The nullifier key is one element as stored, its ciphertext packs to
    // one. The old key closes the statement.
    let tail = [header.nullifier_pubkey]
        .into_iter()
        .chain(pack_be::<31, 1>(&header.nullifier_ciphertext))
        .chain(old_key);

    // 6. Left fold with Poseidon. The chain binds each element to its position.
    let mut elements = head.chain(slots).chain(tail);
    let first = elements.next().unwrap_or_default();
    elements.try_fold(first, |chain, element| {
        hashv(
            Parameters::Bn254X5,
            Endianness::BigEndian,
            &[&chain, &element],
        )
        .map(|hash| hash.to_bytes())
    })
}
