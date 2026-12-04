//! Real proofs from the host prover. A record encrypted from its secrets
//! proves. A wrong secret, a bad holder key and a tampered record each fail.

use std::{
    io::Write,
    mem::offset_of,
    process::{Command, Stdio},
};

use proven_key_storage_interface::record::{Entry, Header, KeyRecord, OldKey};
use proven_key_storage_prover::{
    encrypt::{encrypt_record, Channel, Holder, ENTRY_LABEL},
    prove, ProveError, Secrets,
};
use spr_keypair::X25519Keypair;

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

/// Fixed secrets of `epoch`. `previous` is the viewing secret of the epoch
/// before, and of the same epoch at create.
fn secrets(epoch: u8) -> Secrets {
    Secrets {
        viewing: clamped(10 + epoch),
        ephemeral: clamped(50 + epoch),
        nullifier: [7; 31],
        previous: clamped(10 + epoch.saturating_sub(1)),
    }
}

#[test]
fn proves_create_and_rotation_and_refuses_each_wrong_secret() {
    let vault = [9; 32];
    let create = encrypt_record(vault, &holders(3), &secrets(0), None).unwrap();
    prove(&create, &secrets(0)).unwrap();

    let rotation = encrypt_record(
        vault,
        &holders(2),
        &secrets(1),
        Some(&KeyRecord::parse(&create).unwrap()),
    )
    .unwrap();
    prove(&rotation, &secrets(1)).unwrap();

    let wrong = [
        Secrets {
            viewing: clamped(99),
            ..secrets(1)
        },
        Secrets {
            nullifier: [8; 31],
            ..secrets(1)
        },
        Secrets {
            previous: clamped(98),
            ..secrets(1)
        },
        Secrets {
            ephemeral: clamped(97),
            ..secrets(1)
        },
    ];
    for secrets in wrong {
        assert!(prove(&rotation, &secrets).is_err());
    }

    let mut unclamped = secrets(0);
    unclamped.viewing[0] |= 1;
    let record = encrypt_record(vault, &holders(1), &unclamped, None).unwrap();
    assert!(prove(&record, &unclamped).is_err());

    let mut tampered = create.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(prove(&tampered, &secrets(0)).is_err());
}

/// A create for one holder, its entry overwritten with `key` and a ciphertext
/// under `dh`. It skips the key checks of `encrypt`.
fn record_for_holder_key(key: [u8; 33], dh: [u8; 32]) -> Vec<u8> {
    const KEY: usize = size_of::<Header>() + offset_of!(Entry, viewing_pubkey);
    const CIPHERTEXT: usize = size_of::<Header>() + offset_of!(Entry, ciphertext);
    let secrets = secrets(0);
    let mut record = encrypt_record([9; 32], &holders(1), &secrets, None).unwrap();
    let mut ciphertext = secrets.viewing;
    Channel {
        dh: &dh,
        ephemeral_pubkey: X25519Keypair::from_bytes(&secrets.ephemeral)
            .pubkey()
            .as_bytes(),
        recipient_pubkey: &key,
    }
    .apply(ENTRY_LABEL, &mut ciphertext)
    .unwrap();
    record[KEY..CIPHERTEXT].copy_from_slice(&key);
    record[CIPHERTEXT..CIPHERTEXT + 32].copy_from_slice(&ciphertext);
    record
}

#[test]
fn refuses_a_holder_key_outside_the_encoding_or_of_low_order() {
    // A valid key with the X25519 result supplied by hand proves.
    let ephemeral = X25519Keypair::from_bytes(&secrets(0).ephemeral);
    let holder = X25519Keypair::from_bytes(&clamped(200)).pubkey();
    let dh = *ephemeral.ecdh(&holder).unwrap();
    prove(&record_for_holder_key(*holder.as_bytes(), dh), &secrets(0)).unwrap();

    let mut wrong_tag = *holder.as_bytes();
    wrong_tag[0] = 5;
    // The base point plus the field prime, the same point to X25519.
    let mut noncanonical = [0xff; 33];
    noncanonical[..2].copy_from_slice(&[4, 0xf6]);
    noncanonical[32] = 0x7f;
    let mut base_point_dh = [0; 32];
    base_point_dh.copy_from_slice(&ephemeral.pubkey().as_bytes()[1..]);
    let mut low_order = [0; 33];
    low_order[0] = 4;

    for (key, dh) in [
        (wrong_tag, dh),
        (noncanonical, base_point_dh),
        (low_order, [0; 32]),
    ] {
        assert!(prove(&record_for_holder_key(key, dh), &secrets(0)).is_err());
    }
}

#[test]
fn refuses_the_lower_secret_of_a_public_key() {
    // 1. The clamped secrets on each side of four times the subgroup order
    // share one public key.
    let mut lower = [0; 32];
    lower[..16].copy_from_slice(&[
        0xb0, 0x4f, 0xd7, 0x73, 0x69, 0x8c, 0x49, 0x60, 0x59, 0x73, 0xde, 0x8b, 0x7a, 0xe7, 0x7b,
        0x53,
    ]);
    lower[31] = 0x40;
    let mut upper = lower;
    upper[0] = 0xb8;
    let pubkey = |secret| *X25519Keypair::from_bytes(&secret).pubkey().as_bytes();
    assert_eq!(pubkey(lower), pubkey(upper));

    // 2. As a viewing secret only the upper one proves.
    let vault = [9; 32];
    let create = |viewing| {
        let secrets = Secrets {
            viewing,
            ..secrets(0)
        };
        let record = encrypt_record(vault, &holders(1), &secrets, None).unwrap();
        prove(&record, &secrets).map(|_| record)
    };
    let created = create(upper).unwrap();
    assert!(create(lower).is_err());

    // 3. As a previous secret only the upper one proves.
    let rotate = |previous| {
        let secrets = Secrets {
            previous,
            ..secrets(1)
        };
        let previous = KeyRecord::parse(&created).unwrap();
        let record = encrypt_record(vault, &holders(1), &secrets, Some(&previous)).unwrap();
        prove(&record, &secrets)
    };
    rotate(upper).unwrap();
    assert!(rotate(lower).is_err());
}

#[test]
fn refuses_one_changed_bit_in_each_proven_field_and_each_secret_outside_the_clamp() {
    // 1. An epoch 1 record for two holders proves.
    let vault = [9; 32];
    let create = encrypt_record(vault, &holders(2), &secrets(0), None).unwrap();
    let previous = KeyRecord::parse(&create).unwrap();
    let rotation = encrypt_record(vault, &holders(2), &secrets(1), Some(&previous)).unwrap();
    prove(&rotation, &secrets(1)).unwrap();

    // 2. One changed bit in a field of the statement fails. The second byte of
    // a public key keeps its tag.
    let entry = size_of::<Header>();
    let old_key = entry + 2 * size_of::<Entry>();
    for offset in [
        offset_of!(Header, shared_viewing_pubkey) + 1,
        offset_of!(Header, ephemeral_pubkey) + 1,
        offset_of!(Header, nullifier_pubkey),
        offset_of!(Header, nullifier_ciphertext),
        entry + offset_of!(Entry, viewing_pubkey) + 1,
        entry + offset_of!(Entry, ciphertext),
        old_key + offset_of!(OldKey, viewing_pubkey) + 1,
        old_key + offset_of!(OldKey, ciphertext),
    ] {
        let mut tampered = rotation.clone();
        tampered[offset] ^= 1;
        let proved = prove(&tampered, &secrets(1));
        assert!(
            matches!(proved, Err(ProveError::Witness)),
            "offset {offset}"
        );
    }

    // 3. X25519 clamps each secret below to the secret of the same public key.
    let mut unset = secrets(1);
    unset.viewing[31] &= !64;
    let mut low = secrets(1);
    low.previous[0] |= 1;
    let mut high = secrets(1);
    high.viewing[31] |= 128;
    let mut high_previous = secrets(1);
    high_previous.previous[31] |= 128;
    for secrets in [unset, low, high, high_previous] {
        let record = encrypt_record(vault, &holders(2), &secrets, Some(&previous)).unwrap();
        let proved = prove(&record, &secrets);
        assert!(matches!(proved, Err(ProveError::Witness)));
    }
}

#[test]
fn keeps_each_witness_value_out_of_a_failed_proof() {
    // 1. The library error of a wrong secret has a fixed text.
    let record = encrypt_record([9; 32], &holders(1), &secrets(0), None).unwrap();
    let wrong = Secrets {
        viewing: clamped(99),
        ..secrets(0)
    };
    let error = prove(&record, &wrong).unwrap_err();
    assert!(matches!(error, ProveError::Witness));
    let digit = |text: &str| text.contains(|character: char| character.is_ascii_digit());
    assert!(!digit(&format!("{error} {error:?}")));

    // 2. The prover binary prints nothing to stdout and the same error to
    // stderr.
    let mut child = Command::new(env!("CARGO_BIN_EXE_proven-key-storage-prove"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = [
        &record[..],
        &wrong.viewing,
        &wrong.ephemeral,
        &wrong.nullifier,
        &wrong.previous,
    ]
    .map(hex::encode)
    .join("\n");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(lines.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "Error: Witness\n"
    );
}
