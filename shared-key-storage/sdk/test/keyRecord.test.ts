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
import {
  requireCurrentKeyRecord,
  type VaultRegistry,
} from "../src/core/account.js";
import {
  SecretKind,
  encodeEntryContext,
  encryptToSigner,
  encryptUnderSharedSecret,
} from "../src/encryption.js";
import { checkProposedKeyRecord } from "../src/core/approve.js";
import {
  deriveMemberKemKeypair,
  memberFromShieldedKeypair,
  memberToKeyRecipient,
} from "../src/core/member.js";
import { checkMemberEntryDecrypts } from "../src/core/recover.js";
import {
  createFakeSprClient,
  seedPublishedRecord,
  seedUploadedRecord,
  type FakeAccounts,
} from "./storageAccounts.js";

interface TestMember {
  readonly address: Address;
  readonly keypair: ShieldedKeypair;
}

function createTestMember(): TestMember {
  const keypair = ShieldedKeypair.generate();
  return { address: keypair.shieldedAddress().solanaAddress(), keypair };
}

/** The ML-KEM key `member` decrypts its entry with; it lives as long as the test. */
function kemKeypairOf(member: TestMember): MlKemKeypair {
  return deriveMemberKemKeypair(memberFromShieldedKeypair(member.keypair));
}

function keyRecipientsOf(members: readonly TestMember[]) {
  return members.map(({ keypair }) =>
    memberToKeyRecipient(memberFromShieldedKeypair(keypair)),
  );
}

async function generateAddress(): Promise<Address> {
  return (await generateKeyPairSigner()).address;
}

const vaultsByAccountId = new Map<Address, Address>();

/** The vault of the wallet account `accountId`: one generated address each. */
async function getOrCreateVaultAddress(accountId: Address): Promise<Address> {
  const vault = vaultsByAccountId.get(accountId) ?? (await generateAddress());
  vaultsByAccountId.set(accountId, vault);
  return vault;
}

/**
 * An approver's checks of `record`, uploaded and frozen under the vault of
 * `accountId`, against a chain whose storage pointer names `published` for
 * that vault, or no pointer at all: the proposed record, then its own entry.
 */
async function approveProposedKeyRecord(
  record: KeyRecord,
  approver: TestMember,
  published?: KeyRecord,
  accountId: Address = record.accountId,
): Promise<void> {
  const accounts: FakeAccounts = new Map();
  if (published !== undefined) {
    const vault = await getOrCreateVaultAddress(published.accountId);
    await seedPublishedRecord(accounts, {
      owner: vault,
      recordAddress: await generateAddress(),
      bytes: encodeKeyRecord(published),
    });
  }
  const uploadAddress = await generateAddress();
  seedUploadedRecord(accounts, {
    owner: await getOrCreateVaultAddress(accountId),
    recordAddress: uploadAddress,
    bytes: encodeKeyRecord(record),
  });
  await checkProposedKeyRecord({
    client: createFakeSprClient(accounts),
    accountId: accountId,
    vault: await getOrCreateVaultAddress(accountId),
    record,
    uploadAddress,
  });
  checkMemberEntryDecrypts(record, memberFromShieldedKeypair(approver.keypair));
}

function createKeyRecordFixture(
  accountId: Address,
  members: readonly TestMember[],
  epoch = 0n,
) {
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
    recipients: keyRecipientsOf(members),
  });
  return { record, viewingKey, nullifierKey, previousViewingKeys };
}

function rotateKeyRecordFixture(
  previous: ReturnType<typeof createKeyRecordFixture>,
  members: readonly TestMember[],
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
    recipients: keyRecipientsOf(members),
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
    const members = [
      createTestMember(),
      createTestMember(),
      createTestMember(),
    ];
    const { record, viewingKey, nullifierKey } = createKeyRecordFixture(
      await generateAddress(),
      members,
    );
    for (const { address, keypair } of members) {
      const secrets = recoverSharedSecrets(
        record,
        address,
        kemKeypairOf({ address, keypair }),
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
    const members = [createTestMember(), createTestMember()];
    const { record } = createKeyRecordFixture(
      await generateAddress(),
      members,
      7n,
    );
    const encoded = encodeKeyRecord(record);
    // 176 fixed, 3217 per signer (X25519 viewing secret) and 97 per old key.
    assert.equal(encoded.length, 176 + 3217 * 2 + 97 * 7);
    assert.deepEqual(decodeKeyRecord(encoded), record);
  });

  it("sorts entries by signer", async () => {
    const members = [
      createTestMember(),
      createTestMember(),
      createTestMember(),
      createTestMember(),
    ];
    const { record } = createKeyRecordFixture(await generateAddress(), members);
    const signers = record.entries.map((entry) => entry.signer);
    assert.deepEqual(signers, [...signers].sort(compareAddresses));
  });

  it("a signer detects a garbage ciphertext in its entry", async () => {
    const tamperedMember = createTestMember();
    const otherMember = createTestMember();
    const members = [tamperedMember, otherMember];
    const { record } = createKeyRecordFixture(await generateAddress(), members);
    const tampered: KeyRecord = {
      ...record,
      entries: record.entries.map((entry) =>
        entry.signer === tamperedMember.address
          ? { ...entry, ciphertext: entry.ciphertext.map((byte) => byte ^ 1) }
          : entry,
      ),
    } as KeyRecord;
    assert.throws(
      () =>
        recoverSharedSecrets(
          tampered,
          tamperedMember.address,
          kemKeypairOf(tamperedMember),
        ),
      /does not authenticate/,
    );
    assert.doesNotThrow(() =>
      recoverSharedSecrets(
        tampered,
        otherMember.address,
        kemKeypairOf(otherMember),
      ),
    );
  });

  it("every signer detects a garbage nullifier ciphertext", async () => {
    const members = [createTestMember(), createTestMember()];
    const { record } = createKeyRecordFixture(await generateAddress(), members);
    const tampered = {
      ...record,
      nullifierCiphertext: record.nullifierCiphertext.map((byte) => byte ^ 1),
    } as KeyRecord;
    for (const { address, keypair } of members) {
      assert.throws(
        () =>
          recoverSharedSecrets(
            tampered,
            address,
            kemKeypairOf({ address, keypair }),
          ),
        /does not authenticate/,
      );
    }
  });

  it("a validly encrypted but wrong viewing secret is rejected", async () => {
    const member = createTestMember();
    const accountId = await generateAddress();
    const { record } = createKeyRecordFixture(accountId, [member]);
    const otherSecret = ViewingKey.generate().secretBytes();
    const forgedEntry = encryptToSigner(
      kemKeypairOf(member).publicKey(),
      encodeEntryContext(
        { accountId, epoch: record.epoch, kind: SecretKind.X25519ViewingKey },
        member.address,
      ),
      otherSecret,
    );
    const forged: KeyRecord = {
      ...record,
      entries: record.entries.map((entry) => ({ ...entry, ...forgedEntry })),
    };
    assert.throws(
      () => recoverSharedSecrets(forged, member.address, kemKeypairOf(member)),
      /shared viewing secret does not match/,
    );
  });

  it("a validly encrypted but wrong nullifier secret is rejected", async () => {
    const member = createTestMember();
    const accountId = await generateAddress();
    const { record, viewingKey } = createKeyRecordFixture(accountId, [member]);
    const forged: KeyRecord = {
      ...record,
      nullifierCiphertext: encryptUnderSharedSecret(
        viewingKey.secretBytes(),
        { accountId, epoch: record.epoch, kind: SecretKind.Nullifier },
        0,
        generateNullifierKey().secretBytes(),
      ),
    };
    assert.throws(
      () => recoverSharedSecrets(forged, member.address, kemKeypairOf(member)),
      /nullifier secret does not match/,
    );
  });

  it("a validly encrypted but wrong old viewing secret is rejected", async () => {
    const member = createTestMember();
    const accountId = await generateAddress();
    const { record, viewingKey } = createKeyRecordFixture(
      accountId,
      [member],
      1n,
    );
    const [oldViewingKey] = record.oldViewingKeys;
    assert.ok(oldViewingKey !== undefined);
    const forged: KeyRecord = {
      ...record,
      oldViewingKeys: [
        {
          ...oldViewingKey,
          ciphertext: encryptUnderSharedSecret(
            viewingKey.secretBytes(),
            {
              accountId,
              epoch: record.epoch,
              kind: SecretKind.X25519ViewingKey,
            },
            0,
            ViewingKey.generate().secretBytes(),
          ),
        },
      ],
    };
    assert.throws(
      () => recoverOldViewingKeys(forged, viewingKey),
      /does not match its public key/,
    );
  });

  it("a non-signer has no entry", async () => {
    const { record } = createKeyRecordFixture(await generateAddress(), [
      createTestMember(),
    ]);
    const outsider = createTestMember();
    assert.throws(
      () =>
        recoverSharedSecrets(record, outsider.address, kemKeypairOf(outsider)),
      /has no entry/,
    );
  });

  it("new signers recover every earlier key from the latest record alone", async () => {
    const alice = createTestMember();
    const bob = createTestMember();
    const carol = createTestMember();
    const first = createKeyRecordFixture(await generateAddress(), [alice]);
    const second = rotateKeyRecordFixture(first, [alice, bob]);
    const third = rotateKeyRecordFixture(second, [alice, carol]);
    checkKeyHistory(second.record, first.record);
    await approveProposedKeyRecord(third.record, carol, second.record);
    const secrets = recoverSharedSecrets(
      third.record,
      carol.address,
      kemKeypairOf(carol),
    );
    const recoveredOldViewingKeys = recoverOldViewingKeys(
      third.record,
      secrets.viewingKey,
    );
    try {
      assert.deepEqual(
        recoveredOldViewingKeys.map((key) => key.secretBytes()),
        [first.viewingKey.secretBytes(), second.viewingKey.secretBytes()],
      );
      assert.deepEqual(
        decodeKeyRecord(encodeKeyRecord(third.record)),
        third.record,
      );
      assert.throws(
        () =>
          recoverSharedSecrets(third.record, bob.address, kemKeypairOf(bob)),
        /no entry/,
      );
      assert.throws(
        () => recoverOldViewingKeys(third.record, first.viewingKey),
        /current shared viewing key/,
      );
    } finally {
      recoveredOldViewingKeys.forEach((key) => key.destroy());
      secrets.viewingKey.destroy();
      secrets.nullifierKey.destroy();
    }
  });

  it("binds each historical secret to its position and a fresh salt", async () => {
    const fixture = createKeyRecordFixture(
      await generateAddress(),
      [createTestMember()],
      2n,
    );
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
    const alice = createTestMember();
    const first = createKeyRecordFixture(await generateAddress(), [alice]);
    const second = rotateKeyRecordFixture(first, [alice]);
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
      approveProposedKeyRecord(tampered, alice, first.record),
      /does not authenticate/,
    );
  });

  it("approvers reject omitted or substituted old keys and require the previous record", async () => {
    const alice = createTestMember();
    const first = createKeyRecordFixture(await generateAddress(), [alice]);
    const second = rotateKeyRecordFixture(first, [alice]);
    const third = rotateKeyRecordFixture(second, [alice]);
    await assert.rejects(
      approveProposedKeyRecord(second.record, alice),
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
      recipients: keyRecipientsOf([alice]),
    });
    await assert.rejects(
      approveProposedKeyRecord(substituted, alice, first.record),
      /complete previous history/,
    );
  });

  it("approvers check against the record on chain, not one the rotator supplies", async () => {
    const alice = createTestMember();
    const first = createKeyRecordFixture(await generateAddress(), [alice]);
    const second = rotateKeyRecordFixture(first, [alice]);
    const third = rotateKeyRecordFixture(second, [alice]);
    // `third` extends `second`, but the vault's pointer still names `first`.
    await approveProposedKeyRecord(third.record, alice, second.record);
    await assert.rejects(
      approveProposedKeyRecord(third.record, alice, first.record),
      /does not extend the previous record/,
    );
    await assert.rejects(
      approveProposedKeyRecord(
        first.record,
        alice,
        undefined,
        await generateAddress(),
      ),
      /key record belongs to/,
    );
  });

  it("a record must extend the previous record's account, epoch and nullifier key", async () => {
    const alice = createTestMember();
    const first = createKeyRecordFixture(await generateAddress(), [alice]);
    const second = rotateKeyRecordFixture(first, [alice]);
    const third = rotateKeyRecordFixture(second, [alice]);
    const otherFixture = createKeyRecordFixture(await generateAddress(), [
      alice,
    ]);
    const cases: [string, KeyRecord, KeyRecord][] = [
      [
        "another Settings account",
        second.record,
        { ...first.record, accountId: otherFixture.record.accountId },
      ],
      ["a skipped epoch", third.record, first.record],
      [
        "a different nullifier key",
        second.record,
        {
          ...first.record,
          nullifierPublicKey: otherFixture.record.nullifierPublicKey,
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
    const fixture = createKeyRecordFixture(
      await generateAddress(),
      [createTestMember()],
      1n,
    );
    const encoded = encodeKeyRecord(fixture.record);
    assert.throws(() => decodeKeyRecord(encoded.slice(0, -1)), /truncated/);
    assert.throws(() => decodeKeyRecord(encoded.slice(0, -69)), /truncated/);
    assert.throws(
      () => encodeKeyRecord({ ...fixture.record, oldViewingKeys: [] }),
      /count must match/,
    );
  });

  it("the builder rejects duplicate historical keys", async () => {
    const alice = createTestMember();
    const fixture = createKeyRecordFixture(await generateAddress(), [alice]);
    const build = (previousViewingKeys: ViewingKey[], epoch: bigint) =>
      buildKeyRecord({
        accountId: fixture.record.accountId,
        epoch,
        secrets: {
          viewingKey: fixture.viewingKey,
          nullifierKey: fixture.nullifierKey,
        },
        previousViewingKeys,
        recipients: keyRecipientsOf([alice]),
      });
    assert.throws(() => build([fixture.viewingKey], 1n), /duplicate key/);
    const duplicateViewingKey = ViewingKey.generate();
    assert.throws(
      () => build([duplicateViewingKey, duplicateViewingKey], 2n),
      /duplicate key/,
    );
    assert.throws(() => build([], 1n), /every previous epoch/);
  });

  it("the current record must match the signers and the registered key", async () => {
    const accountId = await generateAddress();
    const [alice, bob, carol] = [
      createTestMember(),
      createTestMember(),
      createTestMember(),
    ];
    const first = createKeyRecordFixture(accountId, [alice, bob], 0n).record;
    const second = createKeyRecordFixture(accountId, [alice, carol], 1n).record;
    const signers = [alice, carol].map(({ address }) => address);
    const publishedKeyRecord = {
      address: await generateAddress(),
      record: second,
    };
    const registry: VaultRegistry = {
      registeredViewingPublicKey: second.sharedViewingPublicKey,
      publishedKeyRecord,
    };
    assert.deepEqual(
      requireCurrentKeyRecord(registry, accountId, signers),
      publishedKeyRecord,
    );

    const mismatches: [string, () => unknown, RegExp][] = [
      [
        "a signer set the record does not name",
        () =>
          requireCurrentKeyRecord(registry, accountId, [
            alice.address,
            bob.address,
          ]),
        /does not match/,
      ],
      [
        "a registered key other than the record's",
        () =>
          requireCurrentKeyRecord(
            {
              ...registry,
              registeredViewingPublicKey: first.sharedViewingPublicKey,
            },
            accountId,
            signers,
          ),
        /does not match/,
      ],
      [
        "another Settings account",
        () => requireCurrentKeyRecord(registry, alice.address, signers),
        /does not match/,
      ],
      [
        "no record",
        () =>
          requireCurrentKeyRecord(
            { ...registry, publishedKeyRecord: undefined },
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
    const alice = createTestMember();
    const bob = createTestMember();
    const first = createKeyRecordFixture(await generateAddress(), [alice, bob]);
    const rotatedFixture = rotateKeyRecordFixture(first, [alice, bob]);
    checkKeyHistory(rotatedFixture.record, first.record);
    const aliceEntry = first.record.entries.find(
      (entry) => entry.signer === alice.address,
    );
    assert.ok(aliceEntry);
    const forgedBobRecord = {
      ...rotatedFixture.record,
      entries: rotatedFixture.record.entries.map((entry) =>
        entry.signer === bob.address
          ? { ...entry, kemPublicKey: aliceEntry.kemPublicKey }
          : entry,
      ),
    };
    assert.throws(
      () => checkKeyHistory(forgedBobRecord, first.record),
      /differs from its previous entry/,
    );
  });

  it("the codec rejects an unsupported tag and wrong lengths", async () => {
    const fixture = createKeyRecordFixture(await generateAddress(), [
      createTestMember(),
    ]);
    const encoded = encodeKeyRecord(fixture.record);
    // The shared viewing key's tag follows the 32-byte account id and u64 epoch.
    const tagOffset = 32 + 8;
    const invalidTagBytes = encoded.slice();
    invalidTagBytes.set([0xff], tagOffset);
    assert.throws(
      () => decodeKeyRecord(invalidTagBytes),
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
    const alice = createTestMember();
    const viewRoot = alice.keypair.v2()?.viewRoot();
    assert.ok(viewRoot);
    const kem768Keypair = viewRoot.mlKemKeypair(ViewingScheme.MlKem768);
    viewRoot.destroy();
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
              {
                signer: alice.address,
                kemPublicKey: kem768Keypair.publicKey(),
              },
            ],
          }),
        /not an ML-KEM-1024 key/,
      );
    } finally {
      kem768Keypair.destroy();
    }
  });

  it("encodes to the size the design gives", async () => {
    const members = [createTestMember(), createTestMember()];
    const fixture = createKeyRecordFixture(
      await generateAddress(),
      members,
      3n,
    );
    assert.equal(
      encodeKeyRecord(fixture.record).length,
      176 + 3217 * members.length + 97 * 3,
    );
  });
});
