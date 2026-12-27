/**
 * The key record encryption. The construction under the shared secret is
 * pinned to the documented bytes, computed here independently with Node's
 * crypto, so a change to the format fails even though encryption and decryption
 * would still agree with each other.
 */
import assert from "node:assert/strict";
import { createCipheriv, hkdfSync, randomBytes } from "node:crypto";
import { describe, it } from "node:test";

import { getAddressEncoder, type Address } from "@solana/kit";
import { MlKemKeypair, ViewingScheme, bytes64 } from "@heliuslabs/spr/keypair";

import {
  SALT_LENGTH,
  SecretKind,
  TAG_LENGTH,
  decryptFromSigner,
  decryptUnderSecret,
  encryptToSigner,
  encryptUnderSecret,
  entryContext,
  type EncryptionPlace,
} from "../src/encryption.js";

const ACCOUNT = "11111111111111111111111111111112" as Address;
const SIGNER = "11111111111111111111111111111113" as Address;
const place: EncryptionPlace = {
  accountId: ACCOUNT,
  epoch: 3n,
  kind: SecretKind.X25519ViewingKey,
};

const utf8 = new TextEncoder();
const addressEncoder = getAddressEncoder();

function keypair(): MlKemKeypair {
  return MlKemKeypair.fromSeed(
    ViewingScheme.MlKem1024,
    bytes64(Uint8Array.from(randomBytes(64))),
  );
}

/** The documented info: label length, label, account, epoch, kind, index. */
function documentedInfo(index: number): Buffer {
  const label = utf8.encode("shared-key-storage/key-record/secret/v1");
  const epoch = Buffer.alloc(8);
  epoch.writeBigUInt64BE(place.epoch);
  const indexBytes = Buffer.alloc(4);
  indexBytes.writeUInt32BE(index);
  return Buffer.concat([
    Buffer.from([label.length]),
    label,
    Buffer.from(addressEncoder.encode(ACCOUNT)),
    epoch,
    Buffer.from([place.kind]),
    indexBytes,
  ]);
}

/** salt || AES-256-GCM(HKDF-SHA3-512(secret, salt, info)[0..32], [32..44]). */
function documented(
  secret: Uint8Array,
  salt: Uint8Array,
  index: number,
  plaintext: Uint8Array,
): Uint8Array {
  const okm = Buffer.from(
    hkdfSync("sha3-512", secret, salt, documentedInfo(index), 44),
  );
  const cipher = createCipheriv(
    "aes-256-gcm",
    okm.subarray(0, 32),
    okm.subarray(32, 44),
  );
  return new Uint8Array(
    Buffer.concat([
      salt,
      cipher.update(plaintext),
      cipher.final(),
      cipher.getAuthTag(),
    ]),
  );
}

describe("encryption under the shared secret", () => {
  const secret = Uint8Array.from(randomBytes(32));
  const plaintext = Uint8Array.from(randomBytes(32));

  it("matches the documented construction and round-trips", () => {
    for (const index of [0, 1, 256]) {
      const sealed = encryptUnderSecret(secret, place, index, plaintext);
      assert.equal(sealed.length, SALT_LENGTH + plaintext.length + TAG_LENGTH);
      assert.deepEqual(
        sealed,
        documented(secret, sealed.subarray(0, SALT_LENGTH), index, plaintext),
      );
      assert.deepEqual(
        decryptUnderSecret(secret, place, index, sealed),
        plaintext,
      );
    }
  });

  it("draws a fresh salt for every encryption", () => {
    const first = encryptUnderSecret(secret, place, 0, plaintext);
    const second = encryptUnderSecret(secret, place, 0, plaintext);
    assert.notDeepEqual(first, second);
  });

  it("fails to open in another place, index or secret", () => {
    const sealed = encryptUnderSecret(secret, place, 1, plaintext);
    assert.throws(() => decryptUnderSecret(secret, place, 2, sealed));
    assert.throws(() =>
      decryptUnderSecret(secret, { ...place, epoch: 4n }, 1, sealed),
    );
    assert.throws(() =>
      decryptUnderSecret(
        secret,
        { ...place, kind: SecretKind.Nullifier },
        1,
        sealed,
      ),
    );
    assert.throws(() =>
      decryptUnderSecret(secret, { ...place, accountId: SIGNER }, 1, sealed),
    );
    assert.throws(() =>
      decryptUnderSecret(Uint8Array.from(randomBytes(32)), place, 1, sealed),
    );
  });

  it("fails to open a modified ciphertext, salt or tag", () => {
    const sealed = encryptUnderSecret(secret, place, 0, plaintext);
    for (const offset of [0, SALT_LENGTH, sealed.length - 1]) {
      const modified = Uint8Array.from(sealed);
      modified.set([(modified.at(offset) ?? 0) ^ 1], offset);
      assert.throws(() => decryptUnderSecret(secret, place, 0, modified));
    }
    assert.throws(() =>
      decryptUnderSecret(secret, place, 0, sealed.subarray(0, 20)),
    );
  });
});

describe("encryption to a signer", () => {
  const signerKey = keypair();
  const plaintext = Uint8Array.from(randomBytes(32));
  const context = entryContext(place, SIGNER);

  it("round-trips", () => {
    const entry = encryptToSigner(signerKey.publicKey(), context, plaintext);
    assert.equal(entry.kemCiphertext.length, 1568);
    assert.equal(entry.ciphertext.length, plaintext.length + TAG_LENGTH);
    assert.deepEqual(decryptFromSigner(signerKey, context, entry), plaintext);
  });

  it("uses a fresh encapsulation for every encryption", () => {
    const first = encryptToSigner(signerKey.publicKey(), context, plaintext);
    const second = encryptToSigner(signerKey.publicKey(), context, plaintext);
    assert.notDeepEqual(first.kemCiphertext, second.kemCiphertext);
    assert.notDeepEqual(first.ciphertext, second.ciphertext);
  });

  it("binds the account, epoch, signer and kind", () => {
    const entry = encryptToSigner(signerKey.publicKey(), context, plaintext);
    for (const other of [
      entryContext(place, ACCOUNT),
      entryContext({ ...place, epoch: 4n }, SIGNER),
      entryContext({ ...place, accountId: SIGNER }, SIGNER),
      entryContext({ ...place, kind: SecretKind.ViewRoot }, SIGNER),
    ]) {
      assert.throws(() => decryptFromSigner(signerKey, other, entry));
    }
  });

  it("fails to open for another keypair or a modified ciphertext", () => {
    const entry = encryptToSigner(signerKey.publicKey(), context, plaintext);
    assert.throws(() => decryptFromSigner(keypair(), context, entry));
    const modified = Uint8Array.from(entry.ciphertext);
    modified.set([(modified.at(0) ?? 0) ^ 1], 0);
    assert.throws(() =>
      decryptFromSigner(signerKey, context, { ...entry, ciphertext: modified }),
    );
  });
});
