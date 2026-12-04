// Tests of the codec, the encryption, the open and the client checks with no
// chain. The Rust-encrypted vectors pin the record bytes and the key schedule.
import {
  KeypairError,
  NullifierKey,
  ViewingKey,
  X25519Keypair,
  bytes32,
  initializePoseidon,
} from "@heliuslabs/spr/keypair";
import { beforeAll, describe, expect, it, vi } from "vitest";

import { type Registered, checkApproval, checkClose, checkRead } from "../src/check.js";
import {
  type KeyRecord,
  Refusal,
  type RefusalCode,
  decodeKeyRecord,
  encodeKeyRecord,
} from "../src/record.js";
import { decryptRecord, destroySecrets, encryptRecord } from "../src/encryption.js";
import { address, create, holderKey, holderList, rotation, vectors } from "./vectors.js";

beforeAll(initializePoseidon);

/** The refusal code `run` throws, `undefined` on a pass. */
function refusal(run: () => unknown): RefusalCode | undefined {
  try {
    run();
  } catch (error) {
    if (error instanceof Refusal) return error.code;
    throw error;
  }
  return undefined;
}

const [alice, bob, carol] = vectors.holders as [
  (typeof vectors.holders)[0],
  (typeof vectors.holders)[0],
  (typeof vectors.holders)[0],
];

describe("key record", () => {
  it("round-trips the Rust-encrypted bytes", () => {
    expect(encodeKeyRecord(create())).toEqual(vectors.create.bytes);
    expect(encodeKeyRecord(rotation())).toEqual(vectors.rotation.bytes);
  });

  it("refuses to encode a field of another length", () => {
    const record = create();
    const { sharedViewingPubkey } = record;
    for (const resized of [sharedViewingPubkey.subarray(1), [...sharedViewingPubkey, 0]]) {
      const encode = () =>
        encodeKeyRecord({ ...record, sharedViewingPubkey: Uint8Array.from(resized) });
      expect(encode).toThrow(new RangeError("field length"));
    }
  });

  it("refuses bytes outside the format", () => {
    const { bytes } = vectors.create;
    // 1. Entry 1 copied over entry 0, the holders no longer ascend strictly.
    const swapped = Uint8Array.from(bytes);
    swapped.copyWithin(164, 164 + 97, 164 + 194);
    // 2. Tag byte of the shared viewing public key other than `0x04`.
    const badKey = Uint8Array.from(bytes);
    badKey[32] = 5;
    // 3. `u = 0` in the viewing public key of entry 0, a low-order point.
    const lowOrder = Uint8Array.from(bytes);
    lowOrder.fill(0, 164 + 33, 164 + 65);
    // 4. Nullifier public key above the field modulus.
    const notField = Uint8Array.from(bytes);
    notField.fill(0xff, 98, 130);
    // 5. All four refuse, and so do one byte less and one byte more.
    for (const malformed of [
      bytes.subarray(1),
      Uint8Array.from([...bytes, 0]),
      swapped,
      badKey,
      lowOrder,
      notField,
    ]) {
      expect(refusal(() => decodeKeyRecord(malformed))).toBe("MalformedKeyRecord");
    }
  });
});

describe("open", () => {
  it("refuses the lower secret of a public key", () => {
    const record = decodeKeyRecord(vectors.belowSignBound);
    expect(refusal(() => decryptRecord(record, holderKey(bob)))).toBe("SecretMismatch");
  });

  it("recovers the secrets of the Rust vectors through every old key", () => {
    const secrets = decryptRecord(rotation(), holderKey(bob));
    expect(secrets.viewing.secretBytes()).toEqual(vectors.rotation.viewingSecret);
    expect(secrets.nullifier.secretBytes()).toEqual(vectors.nullifierSecret);
    expect(secrets.history.map((key) => key.secretBytes())).toEqual([vectors.create.viewingSecret]);
    destroySecrets(secrets);
  });

  it("refuses a holder with no entry, a wrong key and each altered ciphertext", () => {
    const record = rotation();
    // 1. The rotation has no entry for carol, and alice's key is not bob's.
    expect(refusal(() => decryptRecord(record, holderKey(carol)))).toBe("NoEntry");
    expect(refusal(() => decryptRecord(record, { holder: bob.address, key: alice.key() }))).toBe(
      "SecretMismatch",
    );
    // 2. Flip the low bit of byte 0 in each ciphertext kind in turn.
    const flip = (bytes: Uint8Array | ArrayLike<number>) =>
      Uint8Array.from(bytes, (byte, index) => (index ? byte : byte ^ 1));
    const altered: KeyRecord[] = [
      // A flipped low bit opens to a secret outside the clamped form.
      {
        ...record,
        entries: record.entries.map((entry) => ({
          ...entry,
          ciphertext: flip(entry.ciphertext),
        })),
      },
      { ...record, nullifierCiphertext: flip(record.nullifierCiphertext) },
      {
        ...record,
        oldKeys: record.oldKeys.map((oldKey) => ({
          ...oldKey,
          ciphertext: flip(oldKey.ciphertext),
        })),
      },
    ];
    // 3. No tag guards a ciphertext, the secret checks of the open catch each.
    for (const tampered of altered) {
      expect(refusal(() => decryptRecord(tampered, holderKey(bob)))).toBe("SecretMismatch");
    }
  });
});

describe("encrypt", () => {
  it("discards a viewing key below the sign bound before encrypting", () => {
    const rejected = ViewingKey.fromBytes(bytes32(new Uint8Array(32)));
    const accepted = ViewingKey.fromBytes(bytes32(vectors.create.viewingSecret));
    using draw = vi.spyOn(ViewingKey, "generate");
    draw.mockReturnValueOnce(rejected).mockReturnValueOnce(accepted);

    const { record } = encryptRecord({ vault: create().vault, holders: holderList(1) });
    expect(() => rejected.publicKey()).toThrow(KeypairError);
    const secrets = decryptRecord(record, holderKey(alice));
    expect(secrets.viewing.secretBytes()).toEqual(vectors.create.viewingSecret);
    destroySecrets(secrets);
  });

  it("encrypts a create and a rotation that its holders open", () => {
    // 1. Create for three holders. carol opens it and encrypts a rotation
    //    without herself.
    const first = encryptRecord({ vault: create().vault, holders: holderList(3) });
    const secrets = decryptRecord(first.record, holderKey(carol));
    const second = encryptRecord({
      vault: first.record.vault,
      holders: holderList(2),
      previous: { record: first.record, secrets },
    });
    expect(second.record.oldKeys).toHaveLength(1);
    expect(second.record.nullifierPubkey).toEqual(first.record.nullifierPubkey);

    // 2. alice opens the encoded rotation and reads the first secret from the
    //    old key. carol has no entry.
    const recovered = decryptRecord(
      decodeKeyRecord(encodeKeyRecord(second.record)),
      holderKey(alice),
    );
    expect(recovered.viewing.secretBytes()).toEqual(second.witness.viewing);
    expect(recovered.history[0]!.secretBytes()).toEqual(first.witness.viewing);
    expect(refusal(() => decryptRecord(second.record, holderKey(carol)))).toBe("NoEntry");
  });

  it("orders holders by address bytes and refuses a duplicate", () => {
    const [first] = holderList(1);
    const holders = [0x20, 0x05].map((byte) => ({
      ...first!,
      holder: address(byte.toString(16).padStart(2, "0").repeat(32)),
    }));
    const { record } = encryptRecord({ vault: create().vault, holders });
    expect(decodeKeyRecord(encodeKeyRecord(record)).entries[0]!.holder).toBe(holders[1]!.holder);
    expect(() => encryptRecord({ vault: record.vault, holders: [first!, first!] })).toThrow(
      RangeError,
    );
  });

  it("refuses a holder key outside the encoding or of low order", () => {
    const [first] = holderList(1);
    const outside = Uint8Array.from(first!.viewingPubkey, (byte, index) => (index ? byte : 5));
    const lowOrder = Uint8Array.of(4, ...new Uint8Array(32));
    for (const viewingPubkey of [outside, lowOrder, new Uint8Array(32)]) {
      const holders = [{ ...first!, viewingPubkey }];
      expect(refusal(() => encryptRecord({ vault: create().vault, holders }))).toBe(
        "InvalidViewingKey",
      );
    }
  });

  it("zeroes every secret copy when a supplied key is destroyed", () => {
    // A destroyed key throws inside `encryptRecord`, after earlier copies exist.
    const secrets = decryptRecord(create(), holderKey(alice));
    const [viewing, nullifier] = [secrets.viewing.clone(), secrets.nullifier.clone()];
    [viewing, nullifier].forEach((key) => key.destroy());
    const hostile = [
      { nullifier },
      { previous: { record: create(), secrets: { ...secrets, viewing } } },
    ];
    for (const supplied of hostile) {
      const spies = [ViewingKey, X25519Keypair, NullifierKey].map((key) =>
        vi.spyOn(key.prototype, "secretBytes"),
      );
      const encrypt = () =>
        encryptRecord({ vault: create().vault, holders: holderList(1), ...supplied });
      expect(encrypt).toThrow(KeypairError);
      const copies = spies.flatMap((spy) =>
        spy.mock.results.flatMap((result) => (result.type === "return" ? [result.value] : [])),
      );
      expect(copies.length).toBeGreaterThanOrEqual(2);
      expect(copies.every((copy) => copy.every((byte) => byte === 0))).toBe(true);
      vi.restoreAllMocks();
    }
    destroySecrets(secrets);
  });
});

describe("checks", () => {
  const registered = (record: KeyRecord): Registered => ({
    viewingPublicKey: record.sharedViewingPubkey,
    nullifierPublicKey: record.nullifierPubkey,
  });
  /** Each entry key registered, plus the vault entry when given. */
  const registry = (record: KeyRecord, vaultEntry?: Registered) =>
    new Map<KeyRecord["vault"], Registered>([
      ...record.entries.map(
        (entry) =>
          [
            entry.holder,
            {
              viewingPublicKey: entry.viewingPubkey,
              nullifierPublicKey: new Uint8Array(32),
            },
          ] as const,
      ),
      ...(vaultEntry ? [[record.vault, vaultEntry] as const] : []),
    ]);
  /**
   * The refusal of `checkApproval` on a passing input with `change` applied.
   * With a `previous` the vault is registered under its keys.
   */
  const approval = (
    record: KeyRecord,
    previous: KeyRecord | undefined,
    change: Partial<Parameters<typeof checkApproval>[0]> = {},
  ) =>
    refusal(() =>
      checkApproval({
        record,
        vault: record.vault,
        holders: record.entries.map((entry) => entry.holder),
        registry: registry(record, previous && registered(previous)),
        previous: previous && { record: previous, wallet: { kind: "none" } },
        wallet: { kind: "none" },
        ...change,
      }),
    );

  it("approves a create and a rotation with an approver that opens", () => {
    expect(
      approval(create(), undefined, {
        approver: { holder: alice.address, key: alice.key() },
      }),
    ).toBeUndefined();
    expect(
      approval(rotation(), create(), {
        approver: { holder: bob.address, key: bob.key() },
      }),
    ).toBeUndefined();
  });

  it("lets a removed holder approve and refuses a repeated entry", () => {
    const [first, second] = [create(), rotation()];
    // carol has no entry in the rotation, she has nothing to open.
    expect(
      approval(second, first, { approver: { holder: carol.address, key: carol.key() } }),
    ).toBeUndefined();
    const repeated = { ...second, entries: [second.entries[0]!, second.entries[0]!] };
    expect(
      approval(repeated, first, { holders: second.entries.map((entry) => entry.holder) }),
    ).toBe("HolderSetMismatch");
  });

  it("refuses each approval fault", () => {
    const [first, second] = [create(), rotation()];
    // 1. Another vault.
    expect(approval(second, first, { vault: alice.address })).toBe("VaultMismatch");
    // 2. A missing holder, another holder and a repeated holder.
    expect(approval(second, first, { holders: [alice.address] })).toBe("HolderSetMismatch");
    const listed = second.entries.map((entry) => entry.holder);
    for (const holders of [
      [alice.address, carol.address],
      [...listed, listed[0]!],
    ]) {
      expect(approval(second, first, { holders })).toBe("HolderSetMismatch");
    }
    // 3. Another registered key and a holder with no registry entry.
    expect(
      approval(second, first, {
        registry: registry(first).set(bob.address, registered(first)),
      }),
    ).toBe("ViewingKeyMismatch");
    expect(
      approval(second, first, {
        registry: new Map([[alice.address, registry(second).get(alice.address)!]]),
      }),
    ).toBe("ViewingKeyMismatch");
    // 4. The vault registered another nullifier public key.
    expect(
      approval(second, first, {
        registry: registry(second, {
          ...registered(first),
          nullifierPublicKey: new Uint8Array(32),
        }),
      }),
    ).toBe("RegistryMismatch");
    // 5. The approver key does not open its entry.
    expect(
      approval(second, first, {
        approver: { holder: bob.address, key: alice.key() },
      }),
    ).toBe("SecretMismatch");

    // 6. History. A rotation with no `previous`, the same epoch, an extra old
    //    key, a last old key for another key and a return to the replaced key.
    expect(approval(second, undefined)).toBe("HistoryMismatch");
    expect(approval(first, first)).toBe("HistoryMismatch");
    expect(approval({ ...second, oldKeys: [...second.oldKeys, ...second.oldKeys] }, first)).toBe(
      "HistoryMismatch",
    );
    expect(
      approval(
        {
          ...second,
          oldKeys: second.oldKeys.map((oldKey) => ({
            ...oldKey,
            viewingPubkey: second.ephemeralPubkey,
          })),
        },
        first,
      ),
    ).toBe("HistoryMismatch");
    expect(approval({ ...second, sharedViewingPubkey: first.sharedViewingPubkey }, first)).toBe(
      "HistoryMismatch",
    );
    // 7. A changed nullifier key fails the registry check. With no vault
    //    entry the history check refuses it.
    const otherNullifier = { ...second, nullifierPubkey: new Uint8Array(32) };
    expect(approval(otherNullifier, first)).toBe("RegistryMismatch");
    expect(approval(otherNullifier, first, { registry: registry(second) })).toBe("HistoryMismatch");
  });

  it("reads only a record the registry names, at or above the floor", () => {
    const record = rotation();
    const read = (change: Partial<Parameters<typeof checkRead>[0]>) =>
      refusal(() =>
        checkRead({
          record,
          vault: record.vault,
          registered: registered(record),
          floor: 1,
          ...change,
        }),
      );
    expect(read({})).toBeUndefined();
    expect(read({ vault: alice.address })).toBe("VaultMismatch");
    expect(read({ registered: undefined })).toBe("RegistryMismatch");
    expect(read({ registered: registered(create()) })).toBe("RegistryMismatch");
    expect(read({ floor: 2 })).toBe("StaleEpoch");
    expect(read({ registered: undefined, floor: 2 })).toBe("RegistryMismatch");
    // The wallet members of a reader. Any other set or a repeat refuses, after
    // the vault check and ahead of the registry check.
    const listed = record.entries.map((entry) => entry.holder);
    expect(read({ holders: listed.toReversed() })).toBeUndefined();
    for (const holders of [
      [],
      listed.slice(1),
      [...listed, carol.address],
      [...listed, listed[0]!],
    ]) {
      expect(read({ holders })).toBe("HolderSetMismatch");
      expect(read({ holders, registered: undefined, floor: 2 })).toBe("HolderSetMismatch");
      expect(read({ holders, vault: alice.address })).toBe("VaultMismatch");
    }
  });

  it("closes with no registry input, for its own vault at or above the floor", () => {
    const record = rotation();
    const close = (change: Partial<Parameters<typeof checkClose>[0]>) =>
      refusal(() => checkClose({ record, vault: record.vault, floor: 1, ...change }));
    expect(close({})).toBeUndefined();
    expect(close({ vault: alice.address })).toBe("VaultMismatch");
    expect(close({ floor: 2 })).toBe("StaleEpoch");
    expect(close({ vault: alice.address, floor: 2 })).toBe("VaultMismatch");
  });

  it("refuses a floor that is no integer", () => {
    const record = rotation();
    const checks = [
      (floor: number) =>
        checkRead({ record, vault: record.vault, registered: registered(record), floor }),
      (floor: number) => checkClose({ record, vault: record.vault, floor }),
    ];
    for (const check of checks) {
      for (const floor of [null, 0.5, "1"] as unknown as number[]) {
        expect(refusal(() => check(floor))).toBe("StaleEpoch");
      }
      // A negative floor accepts each epoch, as 0 does.
      expect(refusal(() => check(-1))).toBeUndefined();
    }
  });
});
