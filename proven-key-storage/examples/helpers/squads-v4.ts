/**
 * Wallet glue of a Squads v4 multisig, through `@sqds/multisig-kit`. The
 * members vote on stored proposals. A vault transaction holds the
 * instructions the vault runs, and on an autonomous multisig a member change
 * is a config transaction of its own.
 * The examples use the first vault, a threshold of two and no time lock.
 * A time lock fails each execute, and a controlled multisig fails the
 * member change.
 */

import assert from "node:assert/strict";

import {
  AccountRole,
  type Address,
  type Instruction,
  bytesEqual,
  generateKeyPairSigner,
} from "@solana/kit";
import {
  Permissions,
  accounts,
  getMultisigPda,
  getProgramConfigPda,
  getProposalPda,
  getTransactionPda,
  getVaultPda,
  instructions as squads,
  utils,
} from "@sqds/multisig-kit";

import { type Member, type Session, addresses, membersAmong } from "../common.js";

/** A multisig derives many vaults, the examples use the first. */
const VAULT_INDEX = 0;
const THRESHOLD = 2;

/** One stored transaction of a multisig, by its index. */
type Stored = Readonly<{ multisig: Address; transactionIndex: bigint }>;

/** The vault, the members and the wallet kind of `multisig`. */
export async function readMultisig(session: Session, multisig: Address) {
  const { data } = await accounts.fetchMultisig(session.rpc, multisig);
  const [vault] = await getVaultPda({ multisigPda: multisig, index: VAULT_INDEX });
  const keys = data.members.map((member) => member.key);
  const wallet = { kind: "squadsV4", settings: multisig } as const;
  return { vault, wallet, members: membersAmong(session, keys) };
}

/** Creates an autonomous multisig of `members`, each with every permission. */
export async function createMultisig(
  session: Session,
  members: readonly Member[],
): Promise<Address> {
  const createKey = await generateKeyPairSigner();
  const [multisig] = await getMultisigPda({ createKey: createKey.address });
  const [config] = await getProgramConfigPda({});
  const { treasury } = (await accounts.fetchProgramConfig(session.rpc, config)).data;
  const create = await squads.multisigCreateV2({
    treasury,
    creator: session.alice.signer,
    multisigPda: multisig,
    configAuthority: null,
    threshold: THRESHOLD,
    members: addresses(members).map((key) => ({ key, permissions: Permissions.all() })),
    timeLock: 0,
    createKey,
    rentCollector: null,
  });
  console.log(`created the multisig ${multisig}: ${await session.send([create])}`);
  return multisig;
}

/**
 * `creator` stores `instructions` as a vault transaction with its proposal.
 * Returns the index the approvers vote on.
 */
export async function storeVaultTransaction(
  session: Session,
  input: Readonly<{ multisig: Address; creator: Member; instructions: readonly Instruction[] }>,
): Promise<bigint> {
  const { multisig, creator } = input;
  const proposal = await nextProposal(session, multisig, creator);
  const [vault] = await getVaultPda({ multisigPda: multisig, index: VAULT_INDEX });
  const signature = await session.send([
    await squads.vaultTransactionCreate({
      ...proposal,
      vaultIndex: VAULT_INDEX,
      ephemeralSigners: 0,
      transactionMessage: { payerKey: vault, instructions: [...input.instructions] },
    }),
    await squads.proposalCreate(proposal),
  ]);
  console.log(
    `${creator.name} stored vault transaction ${proposal.transactionIndex}: ${signature}`,
  );
  return proposal.transactionIndex;
}

/**
 * `creator` stores the change of the members to `members` as a config
 * transaction with its proposal. Returns its index.
 */
export async function storeMemberChange(
  session: Session,
  input: Readonly<{ multisig: Address; creator: Member; members: readonly Member[] }>,
): Promise<bigint> {
  const { multisig, creator } = input;
  const current = addresses((await readMultisig(session, multisig)).members);
  const next = addresses(input.members);
  const proposal = await nextProposal(session, multisig, creator);
  const signature = await session.send([
    await squads.configTransactionCreate({
      ...proposal,
      actions: [
        ...next
          .filter((key) => !current.includes(key))
          .map((key) => ({
            __kind: "AddMember" as const,
            newMember: { key, permissions: Permissions.all() },
          })),
        ...current
          .filter((key) => !next.includes(key))
          .map((oldMember) => ({ __kind: "RemoveMember" as const, oldMember })),
      ],
    }),
    await squads.proposalCreate(proposal),
  ]);
  console.log(`${creator.name} stored member change ${proposal.transactionIndex}: ${signature}`);
  return proposal.transactionIndex;
}

/**
 * The instructions a stored vault transaction holds, for the check of an
 * approver. Refuses a message the approver cannot read in full from the
 * account, one with an address lookup table, another vault, an ephemeral
 * signer or a signer other than the vault.
 */
export async function storedInstructions(
  session: Session,
  { multisig, transactionIndex }: Stored,
): Promise<Instruction[]> {
  const [transaction] = await getTransactionPda({ multisigPda: multisig, index: transactionIndex });
  const { data } = await accounts.fetchVaultTransaction(session.rpc, transaction);
  const { message } = data;
  assert.ok(
    bytesEqual(data.discriminator, accounts.VAULT_TRANSACTION_DISCRIMINATOR),
    "no vault transaction",
  );
  assert.equal(data.multisig, multisig, "the transaction of another multisig");
  assert.equal(data.vaultIndex, VAULT_INDEX, "another vault");
  assert.equal(data.ephemeralSignerBumps.length, 0, "an ephemeral signer");
  assert.equal(message.addressTableLookups.length, 0, "an address lookup table");
  // The compare of an approver sees no key outside an instruction, and the
  // execute needs a signature of each signer key.
  const [vault] = await getVaultPda({ multisigPda: multisig, index: VAULT_INDEX });
  assert.equal(message.numSigners, 1, "a signer other than the vault");
  assert.equal(message.numWritableSigners, 1, "a vault with no writable role");
  assert.equal(message.accountKeys[0], vault, "a first account other than the vault");
  const key = (index: number) => {
    const found = message.accountKeys[index];
    assert.ok(found, "an account index outside the message");
    return found;
  };
  const role = (index: number) => {
    const writable = utils.isStaticWritableIndex(message, index);
    if (utils.isSignerIndex(message, index)) {
      return writable ? AccountRole.WRITABLE_SIGNER : AccountRole.READONLY_SIGNER;
    }
    return writable ? AccountRole.WRITABLE : AccountRole.READONLY;
  };
  return message.instructions.map((compiled) => ({
    programAddress: key(compiled.programIdIndex),
    accounts: Array.from(compiled.accountIndexes, (index) => ({
      address: key(index),
      role: role(index),
    })),
    data: Uint8Array.from(compiled.data),
  }));
}

/**
 * The member set a stored config transaction leaves, for the check of an
 * approver. Refuses each action other than a member change.
 */
export async function storedMemberChange(
  session: Session,
  { multisig, transactionIndex }: Stored,
): Promise<Address[]> {
  const [transaction] = await getTransactionPda({ multisigPda: multisig, index: transactionIndex });
  const { data } = await accounts.fetchConfigTransaction(session.rpc, transaction);
  assert.ok(
    bytesEqual(data.discriminator, accounts.CONFIG_TRANSACTION_DISCRIMINATOR),
    "no config transaction",
  );
  assert.equal(data.multisig, multisig, "the transaction of another multisig");
  const members = new Set(
    (await accounts.fetchMultisig(session.rpc, multisig)).data.members.map(({ key }) => key),
  );
  for (const action of data.actions) {
    if (action.__kind === "AddMember") {
      assert.equal(action.newMember.permissions.mask, Permissions.all().mask, "other permissions");
      members.add(action.newMember.key);
    } else if (action.__kind === "RemoveMember") members.delete(action.oldMember);
    else assert.fail(`a ${action.__kind} action`);
  }
  return [...members];
}

/** `approver` votes for the stored transaction. */
export async function vote(
  session: Session,
  { multisig, transactionIndex, approver }: Stored & Readonly<{ approver: Member }>,
): Promise<void> {
  const approval = await squads.proposalApprove({
    multisigPda: multisig,
    transactionIndex,
    member: approver.signer,
  });
  console.log(
    `${approver.name} approved transaction ${transactionIndex}: ${await session.send([approval])}`,
  );
}

/** Refuses unless the chain holds the proposal of each of `stored` as approved. */
export async function requireApproved(session: Session, stored: readonly Stored[]): Promise<void> {
  for (const { multisig, transactionIndex } of stored) {
    const [proposal] = await getProposalPda({ multisigPda: multisig, transactionIndex });
    const { status } = (await accounts.fetchProposal(session.rpc, proposal)).data;
    assert.equal(status.__kind, "Approved", `transaction ${transactionIndex} is not approved`);
  }
}

/** The execute of an approved vault transaction by `executor`. */
export async function vaultExecution(
  session: Session,
  { multisig, transactionIndex, executor }: Stored & Readonly<{ executor: Member }>,
): Promise<Instruction> {
  const { instruction } = await squads.vaultTransactionExecute({
    rpc: session.rpc,
    multisigPda: multisig,
    transactionIndex,
    member: executor.signer,
  });
  return instruction;
}

/** The execute of an approved member change by `executor`. */
export function memberChangeExecution(
  session: Session,
  { multisig, transactionIndex, executor }: Stored & Readonly<{ executor: Member }>,
): Promise<Instruction> {
  return squads.configTransactionExecute({
    multisigPda: multisig,
    transactionIndex,
    member: executor.signer,
    rentPayer: session.alice.signer,
  });
}

/** The accounts of the next transaction. The session payer pays its rent. */
async function nextProposal(session: Session, multisig: Address, creator: Member) {
  const { data } = await accounts.fetchMultisig(session.rpc, multisig);
  return {
    multisigPda: multisig,
    transactionIndex: data.transactionIndex + 1n,
    creator: creator.signer,
    rentPayer: session.alice.signer,
  };
}
