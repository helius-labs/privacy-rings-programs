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
  AES_GCM_TAG_LENGTH,
  HKDF_SALT_LENGTH,
  SecretKind,
  decryptFromSigner,
  decryptUnderSharedSecret,
  encodeEntryContext,
  encryptToSigner,
  encryptUnderSharedSecret,
  type EncryptionScope,
} from "../src/encryption.js";

const ACCOUNT_ID = "11111111111111111111111111111112" as Address;
const SIGNER_ADDRESS = "11111111111111111111111111111113" as Address;
const encryptionScope: EncryptionScope = {
  accountId: ACCOUNT_ID,
  epoch: 3n,
  kind: SecretKind.X25519ViewingKey,
};

const utf8Encoder = new TextEncoder();
const addressEncoder = getAddressEncoder();

function generateKemKeypair(): MlKemKeypair {
  return MlKemKeypair.fromSeed(
    ViewingScheme.MlKem1024,
    bytes64(Uint8Array.from(randomBytes(64))),
  );
}

/** The documented info: label length, label, account, epoch, kind, index. */
function encodeDocumentedHkdfInfo(index: number): Buffer {
  const label = utf8Encoder.encode("shared-key-storage/key-record/secret/v1");
  const epochBytes = Buffer.alloc(8);
  epochBytes.writeBigUInt64BE(encryptionScope.epoch);
  const indexBytes = Buffer.alloc(4);
  indexBytes.writeUInt32BE(index);
  return Buffer.concat([
    Buffer.from([label.length]),
    label,
    Buffer.from(addressEncoder.encode(ACCOUNT_ID)),
    epochBytes,
    Buffer.from([encryptionScope.kind]),
    indexBytes,
  ]);
}

/** salt || AES-256-GCM(HKDF-SHA3-512(secret, salt, info)[0..32], [32..44]). */
function encryptDocumentedConstruction(
  secret: Uint8Array,
  salt: Uint8Array,
  index: number,
  plaintext: Uint8Array,
): Uint8Array {
  const derivedKeyMaterial = Buffer.from(
    hkdfSync("sha3-512", secret, salt, encodeDocumentedHkdfInfo(index), 44),
  );
  const cipher = createCipheriv(
    "aes-256-gcm",
    derivedKeyMaterial.subarray(0, 32),
    derivedKeyMaterial.subarray(32, 44),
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
      const ciphertextWithSalt = encryptUnderSharedSecret(
        secret,
        encryptionScope,
        index,
        plaintext,
      );
      assert.equal(
        ciphertextWithSalt.length,
        HKDF_SALT_LENGTH + plaintext.length + AES_GCM_TAG_LENGTH,
      );
      assert.deepEqual(
        ciphertextWithSalt,
        encryptDocumentedConstruction(
          secret,
          ciphertextWithSalt.subarray(0, HKDF_SALT_LENGTH),
          index,
          plaintext,
        ),
      );
      assert.deepEqual(
        decryptUnderSharedSecret(
          secret,
          encryptionScope,
          index,
          ciphertextWithSalt,
        ),
        plaintext,
      );
    }
  });

  it("draws a fresh salt for every encryption", () => {
    const firstCiphertext = encryptUnderSharedSecret(
      secret,
      encryptionScope,
      0,
      plaintext,
    );
    const secondCiphertext = encryptUnderSharedSecret(
      secret,
      encryptionScope,
      0,
      plaintext,
    );
    assert.notDeepEqual(firstCiphertext, secondCiphertext);
  });

  it("fails to decrypt in another place, index or secret", () => {
    const ciphertextWithSalt = encryptUnderSharedSecret(
      secret,
      encryptionScope,
      1,
      plaintext,
    );
    assert.throws(() =>
      decryptUnderSharedSecret(secret, encryptionScope, 2, ciphertextWithSalt),
    );
    assert.throws(() =>
      decryptUnderSharedSecret(
        secret,
        { ...encryptionScope, epoch: 4n },
        1,
        ciphertextWithSalt,
      ),
    );
    assert.throws(() =>
      decryptUnderSharedSecret(
        secret,
        { ...encryptionScope, kind: SecretKind.Nullifier },
        1,
        ciphertextWithSalt,
      ),
    );
    assert.throws(() =>
      decryptUnderSharedSecret(
        secret,
        { ...encryptionScope, accountId: SIGNER_ADDRESS },
        1,
        ciphertextWithSalt,
      ),
    );
    assert.throws(() =>
      decryptUnderSharedSecret(
        Uint8Array.from(randomBytes(32)),
        encryptionScope,
        1,
        ciphertextWithSalt,
      ),
    );
  });

  it("fails to decrypt a modified ciphertext, salt or tag", () => {
    const ciphertextWithSalt = encryptUnderSharedSecret(
      secret,
      encryptionScope,
      0,
      plaintext,
    );
    for (const offset of [0, HKDF_SALT_LENGTH, ciphertextWithSalt.length - 1]) {
      const tamperedCiphertext = Uint8Array.from(ciphertextWithSalt);
      tamperedCiphertext.set(
        [(tamperedCiphertext.at(offset) ?? 0) ^ 1],
        offset,
      );
      assert.throws(() =>
        decryptUnderSharedSecret(
          secret,
          encryptionScope,
          0,
          tamperedCiphertext,
        ),
      );
    }
    assert.throws(() =>
      decryptUnderSharedSecret(
        secret,
        encryptionScope,
        0,
        ciphertextWithSalt.subarray(0, 20),
      ),
    );
  });
});

describe("encryption to a signer", () => {
  const signerKemKeypair = generateKemKeypair();
  const plaintext = Uint8Array.from(randomBytes(32));
  const context = encodeEntryContext(encryptionScope, SIGNER_ADDRESS);

  it("round-trips", () => {
    const entry = encryptToSigner(
      signerKemKeypair.publicKey(),
      context,
      plaintext,
    );
    assert.equal(entry.kemCiphertext.length, 1568);
    assert.equal(
      entry.ciphertext.length,
      plaintext.length + AES_GCM_TAG_LENGTH,
    );
    assert.deepEqual(
      decryptFromSigner(signerKemKeypair, context, entry),
      plaintext,
    );
  });

  it("uses a fresh encapsulation for every encryption", () => {
    const firstEntry = encryptToSigner(
      signerKemKeypair.publicKey(),
      context,
      plaintext,
    );
    const secondEntry = encryptToSigner(
      signerKemKeypair.publicKey(),
      context,
      plaintext,
    );
    assert.notDeepEqual(firstEntry.kemCiphertext, secondEntry.kemCiphertext);
    assert.notDeepEqual(firstEntry.ciphertext, secondEntry.ciphertext);
  });

  it("binds the account, epoch, signer and kind", () => {
    const entry = encryptToSigner(
      signerKemKeypair.publicKey(),
      context,
      plaintext,
    );
    for (const otherContext of [
      encodeEntryContext(encryptionScope, ACCOUNT_ID),
      encodeEntryContext({ ...encryptionScope, epoch: 4n }, SIGNER_ADDRESS),
      encodeEntryContext(
        { ...encryptionScope, accountId: SIGNER_ADDRESS },
        SIGNER_ADDRESS,
      ),
      encodeEntryContext(
        { ...encryptionScope, kind: SecretKind.ViewRoot },
        SIGNER_ADDRESS,
      ),
    ]) {
      assert.throws(() =>
        decryptFromSigner(signerKemKeypair, otherContext, entry),
      );
    }
  });

  it("fails to decrypt for another keypair or a modified ciphertext", () => {
    const entry = encryptToSigner(
      signerKemKeypair.publicKey(),
      context,
      plaintext,
    );
    assert.throws(() =>
      decryptFromSigner(generateKemKeypair(), context, entry),
    );
    const tamperedCiphertext = Uint8Array.from(entry.ciphertext);
    tamperedCiphertext.set([(tamperedCiphertext.at(0) ?? 0) ^ 1], 0);
    assert.throws(() =>
      decryptFromSigner(signerKemKeypair, context, {
        ...entry,
        ciphertext: tamperedCiphertext,
      }),
    );
  });
});
