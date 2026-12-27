import assert from "node:assert/strict";
import { before, describe, it } from "node:test";

import { generateKeyPairSigner, type Address } from "@solana/kit";
import {
  MlKemKeypair,
  ShieldedKeypair,
  ViewingKey,
  ViewingScheme,
  bytes64,
  initializePoseidon,
} from "@heliuslabs/spr/keypair";

import {
  buildKeyRecord,
  checkKeyHistory,
  compareAddresses,
  decodeKeyRecord,
  encodeKeyRecord,
  generateNullifierKey,
  recoverSharedSecrets,
  recoverOldViewingKeys,
  type KeyRecord,
} from "../src/keyRecord.js";
import { currentKeyRecord, type VaultRegistry } from "../src/core/account.js";
import { checkProposedKeyRecord } from "../src/core/approve.js";
import {
  memberFromKeypair,
  memberKemKeypair,
  memberRecipient,
} from "../src/core/member.js";
import { checkEntryOpens } from "../src/core/recover.js";
import {
  accountClient,
  publish,
  upload,
  type FakeAccounts,
} from "./storageAccounts.js";

interface Member {
  readonly address: Address;
  readonly keypair: ShieldedKeypair;
}

function member(): Member {
  const keypair = ShieldedKeypair.generate();
  return { address: keypair.shieldedAddress().solanaAddress(), keypair };
}

/** The ML-KEM key `member` opens its entry with; it lives as long as the test. */
function kemOf(member: Member): MlKemKeypair {
  return memberKemKeypair(memberFromKeypair(member.keypair));
}

function recipientsOf(members: readonly Member[]) {
  return members.map(({ keypair }) =>
    memberRecipient(memberFromKeypair(keypair)),
  );
}

async function newAddress(): Promise<Address> {
  return (await generateKeyPairSigner()).address;
}

const vaults = new Map<Address, Address>();

/** The vault of the wallet account `accountId`: one generated address each. */
async function vaultAddress(accountId: Address): Promise<Address> {
  const vault = vaults.get(accountId) ?? (await newAddress());
  vaults.set(accountId, vault);
  return vault;
}

/**
 * An approver's checks of `record`, uploaded and frozen under the vault of
 * `accountId`, against a chain whose storage pointer names `published` for
 * that vault, or no pointer at all: the proposed record, then its own entry.
 */
async function approve(
  record: KeyRecord,
  approver: Member,
  published?: KeyRecord,
  accountId: Address = record.accountId,
): Promise<void> {
  const accounts: FakeAccounts = new Map();
  if (published !== undefined) {
    const vault = await vaultAddress(published.accountId);
    await publish(accounts, {
      owner: vault,
      record: await newAddress(),
      bytes: encodeKeyRecord(published),
    });
  }
  const uploaded = await newAddress();
  upload(accounts, {
    owner: await vaultAddress(accountId),
    record: uploaded,
    bytes: encodeKeyRecord(record),
  });
  await checkProposedKeyRecord({
    client: accountClient(accounts),
    accountId: accountId,
    vault: await vaultAddress(accountId),
    record,
    upload: uploaded,
  });
  checkEntryOpens(record, memberFromKeypair(approver.keypair));
}

function recordFor(accountId: Address, members: readonly Member[], epoch = 0n) {
  const viewingKey = ViewingKey.generate();
  const nullifierKey = generateNullifierKey();
  const previousViewingKeys = Array.from({ length: Number(epoch) }, () =>
    ViewingKey.generate(),
  );
  const record = buildKeyRecord({
    accountId,
    epoch,
    secrets: { viewingKey, nullifierKey },
    previousViewingKeys,
    recipients: recipientsOf(members),
  });
  return { record, viewingKey, nullifierKey, previousViewingKeys };
}

function rotateRecord(
  previous: ReturnType<typeof recordFor>,
  members: readonly Member[],
) {
  const viewingKey = ViewingKey.generate();
  const previousViewingKeys = [
    ...previous.previousViewingKeys,
    previous.viewingKey,
  ];
  const record = buildKeyRecord({
    accountId: previous.record.accountId,
    epoch: previous.record.epoch + 1n,
    secrets: { viewingKey, nullifierKey: previous.nullifierKey },
    previousViewingKeys,
    recipients: recipientsOf(members),
  });
  return {
    record,
    viewingKey,
    nullifierKey: previous.nullifierKey,
    previousViewingKeys,
  };
}

describe("key record", () => {
  before(async () => {
    await initializePoseidon();
  });

  it("every signer recovers both shared secrets", async () => {
    const members = [member(), member(), member()];
    const { record, viewingKey, nullifierKey } = recordFor(
      await newAddress(),
      members,
    );
    for (const { address, keypair } of members) {
      const secrets = recoverSharedSecrets(
        record,
        address,
        kemOf({ address, keypair }),
      );
      assert.deepEqual(
        secrets.viewingKey.secretBytes(),
        viewingKey.secretBytes(),
      );
      assert.deepEqual(
        secrets.nullifierKey.secretBytes(),
        nullifierKey.secretBytes(),
      );
    }
  });

  it("round-trips the signer entries and complete historical key vector", async () => {
    const members = [member(), member()];
    const { record } = recordFor(await newAddress(), members, 7n);
    const encoded = encodeKeyRecord(record);
    // 176 fixed, 3217 per signer (X25519 viewing secret) and 97 per old key.
    assert.equal(encoded.length, 176 + 3217 * 2 + 97 * 7);
    assert.deepEqual(decodeKeyRecord(encoded), record);
  });

  it("sorts entries by signer", async () => {
    const members = [member(), member(), member(), member()];
    const { record } = recordFor(await newAddress(), members);
    const signers = record.entries.map((entry) => entry.signer);
    assert.deepEqual(signers, [...signers].sort(compareAddresses));
  });

  it("a signer detects a garbage ciphertext in its entry", async () => {
    const members = [member(), member()];
    const { record } = recordFor(await newAddress(), members);
    const target = members[0]!;
    const tampered: KeyRecord = {
      ...record,
      entries: record.entries.map((entry) =>
        entry.signer === target.address
          ? { ...entry, ciphertext: entry.ciphertext.map((byte) => byte ^ 1) }
          : entry,
      ),
    } as KeyRecord;
    assert.throws(
      () => recoverSharedSecrets(tampered, target.address, kemOf(target)),
      /does not authenticate/,
    );
    const other = members[1]!;
    assert.doesNotThrow(() =>
      recoverSharedSecrets(tampered, other.address, kemOf(other)),
    );
  });

  it("every signer detects a garbage nullifier ciphertext", async () => {
    const members = [member(), member()];
    const { record } = recordFor(await newAddress(), members);
    const tampered = {
      ...record,
      nullifierCiphertext: record.nullifierCiphertext.map((byte) => byte ^ 1),
    } as KeyRecord;
    for (const { address, keypair } of members) {
      assert.throws(
        () =>
          recoverSharedSecrets(tampered, address, kemOf({ address, keypair })),
        /does not authenticate/,
      );
    }
  });

  it("a non-signer has no entry", async () => {
    const { record } = recordFor(await newAddress(), [member()]);
    const outsider = member();
    assert.throws(
      () => recoverSharedSecrets(record, outsider.address, kemOf(outsider)),
      /has no entry/,
    );
  });

  it("new signers recover every earlier key from the latest record alone", async () => {
    const alice = member();
    const bob = member();
    const carol = member();
    const first = recordFor(await newAddress(), [alice]);
    const second = rotateRecord(first, [alice, bob]);
    const third = rotateRecord(second, [alice, carol]);
    checkKeyHistory(second.record, first.record);
    await approve(third.record, carol, second.record);
    const secrets = recoverSharedSecrets(
      third.record,
      carol.address,
      kemOf(carol),
    );
    const old = recoverOldViewingKeys(third.record, secrets.viewingKey);
    try {
      assert.deepEqual(
        old.map((key) => key.secretBytes()),
        [first.viewingKey.secretBytes(), second.viewingKey.secretBytes()],
      );
      assert.deepEqual(
        decodeKeyRecord(encodeKeyRecord(third.record)),
        third.record,
      );
      assert.throws(
        () => recoverSharedSecrets(third.record, bob.address, kemOf(bob)),
        /no entry/,
      );
      assert.throws(
        () => recoverOldViewingKeys(third.record, first.viewingKey),
        /current shared viewing key/,
      );
    } finally {
      old.forEach((key) => key.destroy());
      secrets.viewingKey.destroy();
      secrets.nullifierKey.destroy();
    }
  });

  it("binds each historical secret to its position and a fresh salt", async () => {
    const fixture = recordFor(await newAddress(), [member()], 2n);
    const [first, second] = fixture.record.oldViewingKeys;
    assert.notDeepEqual(
      first?.ciphertext.subarray(0, 16),
      second?.ciphertext.subarray(0, 16),
    );
    assert.throws(
      () =>
        recoverOldViewingKeys(
          {
            ...fixture.record,
            oldViewingKeys: [...fixture.record.oldViewingKeys].reverse(),
          },
          fixture.viewingKey,
        ),
      /does not authenticate/,
    );
  });

  it("approvers reject corrupted historical ciphertexts", async () => {
    const alice = member();
    const first = recordFor(await newAddress(), [alice]);
    const second = rotateRecord(first, [alice]);
    const tampered: KeyRecord = {
      ...second.record,
      oldViewingKeys: second.record.oldViewingKeys.map((entry) => ({
        ...entry,
        ciphertext: entry.ciphertext.map(
          (byte) => byte ^ 1,
        ) as typeof entry.ciphertext,
      })),
    };
    await assert.rejects(
      approve(tampered, alice, first.record),
      /does not authenticate/,
    );
  });

  it("approvers reject omitted or substituted old keys and require the previous record", async () => {
    const alice = member();
    const first = recordFor(await newAddress(), [alice]);
    const second = rotateRecord(first, [alice]);
    const third = rotateRecord(second, [alice]);
    await assert.rejects(
      approve(second.record, alice),
      /needs the previous key record/,
    );
    assert.throws(
      () =>
        checkKeyHistory(
          {
            ...third.record,
            oldViewingKeys: third.record.oldViewingKeys.slice(1),
          },
          second.record,
        ),
      /count must match/,
    );
    assert.throws(
      () =>
        checkKeyHistory(
          {
            ...third.record,
            oldViewingKeys: [...third.record.oldViewingKeys].reverse(),
          },
          second.record,
        ),
      /complete previous history/,
    );
    const substituted = buildKeyRecord({
      accountId: first.record.accountId,
      epoch: 1n,
      secrets: {
        viewingKey: second.viewingKey,
        nullifierKey: first.nullifierKey,
      },
      previousViewingKeys: [ViewingKey.generate()],
      recipients: recipientsOf([alice]),
    });
    await assert.rejects(
      approve(substituted, alice, first.record),
      /complete previous history/,
    );
  });

  it("approvers check against the record on chain, not one the rotator supplies", async () => {
    const alice = member();
    const first = recordFor(await newAddress(), [alice]);
    const second = rotateRecord(first, [alice]);
    const third = rotateRecord(second, [alice]);
    // `third` extends `second`, but the vault's pointer still names `first`.
    await approve(third.record, alice, second.record);
    await assert.rejects(
      approve(third.record, alice, first.record),
      /does not extend the previous record/,
    );
    await assert.rejects(
      approve(first.record, alice, undefined, await newAddress()),
      /key record belongs to/,
    );
  });

  it("a record must extend the previous record's account, epoch and nullifier key", async () => {
    const alice = member();
    const first = recordFor(await newAddress(), [alice]);
    const second = rotateRecord(first, [alice]);
    const third = rotateRecord(second, [alice]);
    const other = recordFor(await newAddress(), [alice]);
    const cases: [string, KeyRecord, KeyRecord][] = [
      [
        "another Settings account",
        second.record,
        { ...first.record, accountId: other.record.accountId },
      ],
      ["a skipped epoch", third.record, first.record],
      [
        "a different nullifier key",
        second.record,
        {
          ...first.record,
          nullifierPublicKey: other.record.nullifierPublicKey,
        },
      ],
    ];
    for (const [name, record, previous] of cases) {
      assert.throws(
        () => checkKeyHistory(record, previous),
        /does not extend the previous record/,
        name,
      );
    }
  });

  it("the codec rejects missing, truncated and mismatched historical key vectors", async () => {
    const fixture = recordFor(await newAddress(), [member()], 1n);
    const encoded = encodeKeyRecord(fixture.record);
    assert.throws(() => decodeKeyRecord(encoded.slice(0, -1)), /truncated/);
    assert.throws(() => decodeKeyRecord(encoded.slice(0, -69)), /truncated/);
    assert.throws(
      () => encodeKeyRecord({ ...fixture.record, oldViewingKeys: [] }),
      /count must match/,
    );
  });

  it("the builder rejects duplicate historical keys", async () => {
    const alice = member();
    const fixture = recordFor(await newAddress(), [alice]);
    const build = (previousViewingKeys: ViewingKey[], epoch: bigint) =>
      buildKeyRecord({
        accountId: fixture.record.accountId,
        epoch,
        secrets: {
          viewingKey: fixture.viewingKey,
          nullifierKey: fixture.nullifierKey,
        },
        previousViewingKeys,
        recipients: recipientsOf([alice]),
      });
    assert.throws(() => build([fixture.viewingKey], 1n), /duplicate key/);
    const old = ViewingKey.generate();
    assert.throws(() => build([old, old], 2n), /duplicate key/);
    assert.throws(() => build([], 1n), /every previous epoch/);
  });

  it("the current record must match the signers and the registered key", async () => {
    const accountId = await newAddress();
    const [a, b, c] = [member(), member(), member()];
    const first = recordFor(accountId, [a, b], 0n).record;
    const second = recordFor(accountId, [a, c], 1n).record;
    const signers = [a, c].map(({ address }) => address);
    const current = {
      address: await newAddress(),
      record: second,
    };
    const registry: VaultRegistry = {
      viewingPublicKey: second.sharedViewingPublicKey,
      current,
    };
    assert.deepEqual(currentKeyRecord(registry, accountId, signers), current);

    const mismatches: [string, () => unknown, RegExp][] = [
      [
        "a signer set the record does not name",
        () => currentKeyRecord(registry, accountId, [a.address, b.address]),
        /does not match/,
      ],
      [
        "a registered key other than the record's",
        () =>
          currentKeyRecord(
            { ...registry, viewingPublicKey: first.sharedViewingPublicKey },
            accountId,
            signers,
          ),
        /does not match/,
      ],
      [
        "another Settings account",
        () => currentKeyRecord(registry, a.address, signers),
        /does not match/,
      ],
      [
        "no record",
        () =>
          currentKeyRecord(
            { ...registry, current: undefined },
            accountId,
            signers,
          ),
        /no key record/,
      ],
    ];
    for (const [name, lookup, error] of mismatches) {
      assert.throws(lookup, error, name);
    }
  });

  it("rejects a kept signer whose KEM key changed", async () => {
    const alice = member();
    const bob = member();
    const first = recordFor(await newAddress(), [alice, bob]);
    const swapped = rotateRecord(first, [alice, bob]);
    checkKeyHistory(swapped.record, first.record);
    const other = first.record.entries.find((e) => e.signer === alice.address);
    assert.ok(other);
    const forgedBob = {
      ...swapped.record,
      entries: swapped.record.entries.map((entry) =>
        entry.signer === bob.address
          ? { ...entry, kemPublicKey: other.kemPublicKey }
          : entry,
      ),
    };
    assert.throws(
      () => checkKeyHistory(forgedBob, first.record),
      /differs from its previous entry/,
    );
  });

  it("the codec rejects an unsupported tag and wrong lengths", async () => {
    const fixture = recordFor(await newAddress(), [member()]);
    const encoded = encodeKeyRecord(fixture.record);
    // The shared viewing key's tag follows the 32-byte account id and u64 epoch.
    const tagOffset = 32 + 8;
    const badTag = encoded.slice();
    badTag.set([0xff], tagOffset);
    assert.throws(
      () => decodeKeyRecord(badTag),
      /unsupported viewing key scheme tag/,
    );
    assert.throws(
      () =>
        encodeKeyRecord({
          ...fixture.record,
          nullifierCiphertext: fixture.record.nullifierCiphertext.slice(1),
        }),
      /nullifier ciphertext has the wrong length/,
    );
    const [entry] = fixture.record.entries;
    assert.ok(entry);
    assert.throws(
      () =>
        encodeKeyRecord({
          ...fixture.record,
          entries: [{ ...entry, kemCiphertext: entry.kemCiphertext.slice(1) }],
        }),
      /wrong lengths/,
    );
  });

  it("the builder rejects a recipient without an ML-KEM-1024 key", async () => {
    const alice = member();
    const root = alice.keypair.v2()?.viewRoot();
    assert.ok(root);
    const kem768 = root.mlKemKeypair(ViewingScheme.MlKem768);
    root.destroy();
    try {
      assert.throws(
        () =>
          buildKeyRecord({
            accountId: alice.address,
            epoch: 0n,
            secrets: {
              viewingKey: ViewingKey.generate(),
              nullifierKey: generateNullifierKey(),
            },
            previousViewingKeys: [],
            recipients: [
              { key: alice.address, kemPublicKey: kem768.publicKey() },
            ],
          }),
        /not an ML-KEM-1024 key/,
      );
    } finally {
      kem768.destroy();
    }
  });

  it("encodes to the size the design gives", async () => {
    const members = [member(), member()];
    const fixture = recordFor(await newAddress(), members, 3n);
    assert.equal(
      encodeKeyRecord(fixture.record).length,
      176 + 3217 * members.length + 97 * 3,
    );
  });
});
