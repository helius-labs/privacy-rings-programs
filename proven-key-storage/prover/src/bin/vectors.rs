//! Prints the shared test vectors as JSON. The TypeScript client must open
//! the records the Rust reference encryptor writes and refuse the same ones.

use proven_key_storage_interface::record::KeyRecord;
use proven_key_storage_prover::{
    encrypt::{encrypt_record, EncryptError, Holder},
    Secrets,
};
use serde_json::json;
use spr_keypair::X25519Keypair;

/// RFC 7748 clamped secret from one seed byte.
fn clamped(seed: u8) -> [u8; 32] {
    let mut secret = [seed; 32];
    secret[0] &= 248;
    secret[31] = secret[31] & 127 | 64;
    secret
}

fn main() -> Result<(), EncryptError> {
    let vault = [9; 32];
    let holder_secrets = [clamped(100), clamped(101), clamped(102)];
    let holders: Vec<Holder> = (1u8..)
        .zip(&holder_secrets)
        .map(|(index, secret)| Holder {
            address: [index; 32],
            viewing_pubkey: X25519Keypair::from_bytes(secret).pubkey(),
        })
        .collect();
    let secrets = |epoch: u8| Secrets {
        viewing: clamped(10 + epoch),
        ephemeral: clamped(50 + epoch),
        nullifier: [7; 31],
        previous: clamped(10 + epoch.saturating_sub(1)),
    };
    let create = encrypt_record(vault, &holders, &secrets(0), None)?;
    let previous = KeyRecord::parse(&create).expect("encrypted record parses");
    let rotation = encrypt_record(vault, &holders[..2], &secrets(1), Some(&previous))?;

    // Clamped, yet below four times the subgroup order. The client refuses it.
    let mut below_sign_bound = secrets(0);
    below_sign_bound.viewing = [0; 32];
    below_sign_bound.viewing[..16].copy_from_slice(&[
        0xb0, 0x4f, 0xd7, 0x73, 0x69, 0x8c, 0x49, 0x60, 0x59, 0x73, 0xde, 0x8b, 0x7a, 0xe7, 0x7b,
        0x53,
    ]);
    below_sign_bound.viewing[31] = 0x40;
    let refused = encrypt_record(vault, &holders, &below_sign_bound, None)?;

    let vectors = json!({
        "holders": holders.iter().zip(&holder_secrets).map(|(holder, secret)| json!({
            "address": hex::encode(holder.address),
            "viewingSecret": hex::encode(secret),
        })).collect::<Vec<_>>(),
        "nullifierSecret": hex::encode(secrets(0).nullifier),
        "create": { "record": hex::encode(&create), "viewingSecret": hex::encode(secrets(0).viewing) },
        "belowSignBound": hex::encode(&refused),
        "rotation": { "record": hex::encode(&rotation), "viewingSecret": hex::encode(secrets(1).viewing) },
    });
    println!("{vectors:#}");
    Ok(())
}
