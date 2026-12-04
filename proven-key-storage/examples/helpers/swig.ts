/**
 * Wallet glue of a Swig wallet. The members are the Ed25519 authorities of
 * its roles, and the vault is its wallet address. The root role signs for
 * the vault and manages the roles alone, so it is the one approver. The Swig
 * instruction and account layouts are written by hand. The storage program
 * has no member check for a Swig wallet, so its wallet kind is `none`.
 * Each role counts as a member whatever its actions, and a role with another
 * authority type fails each call.
 */

import { STORAGE_PROGRAM_ADDRESS } from "@heliuslabs/proven-key-storage";
import { SHIELDED_POOL_PROGRAM_ID, USER_REGISTRY_PROGRAM_ID } from "@heliuslabs/spr/interface";
import { RECORD_PROGRAM_ADDRESS } from "@solana-program/record";
import { SYSTEM_PROGRAM_ADDRESS } from "@solana-program/system";
import {
  type AccountMeta,
  AccountRole,
  type AccountSignerMeta,
  type Address,
  type Instruction,
  type ReadonlyUint8Array,
  type TransactionSigner,
  address,
  fetchEncodedAccount,
  fixDecoderSize,
  getAddressDecoder,
  getAddressEncoder,
  getBytesDecoder,
  getProgramDerivedAddress,
  getStructDecoder,
  getU16Decoder,
  getU16Encoder,
  getU32Decoder,
  getU32Encoder,
  getU64Encoder,
  getU8Decoder,
  mergeRoles,
} from "@solana/kit";

import { type Member, type Session, addresses, membersAmong } from "../common.js";

export const SWIG_PROGRAM_ADDRESS = address("swigypWHEksbC64pWKwah1WTeh9JXwx8H1rJHLdbQMB");

/** Instruction discriminators, the first `u16` of the data. */
const [CREATE_V1, ADD_AUTHORITY_V1, REMOVE_AUTHORITY_V1, SIGN_V2] = [0, 1, 2, 11];
/** Action types. */
const [SOL_LIMIT, PROGRAM, MANAGE_AUTHORITY] = [1, 3, 8];
const SWIG_DISCRIMINATOR = 1;
/** Authority type of an Ed25519 key. */
const ED25519 = 1;
/** Type, length and boundary ahead of the data of each action. */
const ACTION_HEADER_SIZE = 8;
/** Account cap of `signInstruction`. Each account index is one byte. */
const MAX_INNER_ACCOUNTS = 254;

const u16 = getU16Encoder();
const u32 = getU32Encoder();
const addressBytes = getAddressEncoder();
const concat = (...parts: ReadonlyUint8Array[]) =>
  Uint8Array.from(parts.flatMap((part) => [...part]));

/** Fixed head of a Swig account. The roles follow it back to back. */
const headerDecoder = getStructDecoder([
  ["discriminator", getU8Decoder()],
  ["bump", getU8Decoder()],
  ["id", fixDecoderSize(getBytesDecoder(), 32)],
  ["roleCount", getU16Decoder()],
  ["roleCounter", getU32Decoder()],
  ["reserved", fixDecoderSize(getBytesDecoder(), 8)],
]);
/** Fixed head of one role with an Ed25519 authority. Its actions follow. */
const roleDecoder = getStructDecoder([
  ["authorityType", getU16Decoder()],
  ["authorityLength", getU16Decoder()],
  ["actionCount", getU16Decoder()],
  ["padding", getU16Decoder()],
  ["id", getU32Decoder()],
  /** End of the role, counted from the end of the header. */
  ["boundary", getU32Decoder()],
  ["authority", getAddressDecoder()],
]);

/** One permission of a role with its parameter bytes. */
type SwigAction = Readonly<{ permission: number; data: ReadonlyUint8Array }>;
type Role = Readonly<{ id: number; authority: Address }>;

/** Lets a role add and remove roles. */
const manageAuthority: SwigAction = { permission: MANAGE_AUTHORITY, data: new Uint8Array() };
/** Lets a role call `allowed` through the wallet. */
const program = (allowed: Address): SwigAction => ({
  permission: PROGRAM,
  data: addressBytes.encode(allowed),
});
const solLimit = (lamports: bigint): SwigAction => ({
  permission: SOL_LIMIT,
  data: getU64Encoder().encode(lamports),
});

/** The root role manages roles and calls each program a publication uses. */
const ROOT_ACTIONS = [
  manageAuthority,
  ...[
    SYSTEM_PROGRAM_ADDRESS,
    RECORD_PROGRAM_ADDRESS,
    USER_REGISTRY_PROGRAM_ID,
    STORAGE_PROGRAM_ADDRESS,
  ].map(program),
  solLimit(1_000_000_000n),
];
/**
 * A member role reaches the shielded pool alone, to spend and not to publish.
 * The SOL limit caps the lamports of the vault, not the shielded balance.
 */
const MEMBER_ACTIONS = [program(SHIELDED_POOL_PROGRAM_ID), solLimit(50_000_000n)];

/** The Swig account. It holds the roles. */
async function swigAddress(id: ReadonlyUint8Array): Promise<readonly [Address, number]> {
  return getProgramDerivedAddress({ programAddress: SWIG_PROGRAM_ADDRESS, seeds: ["swig", id] });
}

/** The PDA that signs for the wallet. It is the vault of the key record. */
async function walletAddress(swig: Address): Promise<readonly [Address, number]> {
  return getProgramDerivedAddress({
    programAddress: SWIG_PROGRAM_ADDRESS,
    seeds: ["swig-wallet-address", addressBytes.encode(swig)],
  });
}

/** The vault, the members and the wallet kind of the wallet `swig`. */
export async function readSwig(session: Session, swig: Address) {
  const [vault] = await walletAddress(swig);
  const authorities = (await fetchRoles(session, swig)).map((role) => role.authority);
  return { vault, wallet: { kind: "none" } as const, members: membersAmong(session, authorities) };
}

/** Creates a Swig wallet. The first member gets the root role. */
export async function createSwig(session: Session, members: readonly Member[]): Promise<Address> {
  const [root, ...others] = members;
  if (!root) throw new RangeError("a Swig wallet needs a root member");
  const id = crypto.getRandomValues(new Uint8Array(32));
  const [swig] = await swigAddress(id);
  const payer = session.alice.signer;
  const manage = { swig, payer, authority: root.signer, actingRole: 0 };
  const signature = await session.send([
    await createSwigInstruction({
      payer,
      id,
      authority: root.signer.address,
      actions: ROOT_ACTIONS,
    }),
    ...addresses(others).map((newAuthority) =>
      addAuthorityInstruction({ ...manage, newAuthority, actions: MEMBER_ACTIONS }),
    ),
  ]);
  console.log(`created the Swig wallet ${swig}: ${signature}`);
  return swig;
}

/**
 * The instructions of one transaction. With `members` a role is added for
 * each new member and removed for each dropped one, then the vault runs
 * `instructions` and the role of `authority` signs. All land, or none does.
 * No action of the acting role is checked, and a role with too few actions
 * fails the execute after the upload.
 */
export async function signAsVault(
  session: Session,
  input: Readonly<{
    swig: Address;
    authority: Member;
    instructions: readonly Instruction[];
    members?: readonly Member[];
  }>,
): Promise<Instruction[]> {
  const { swig, instructions } = input;
  const authority = input.authority.signer;
  // Swig names a role by id, not by key.
  const roles = await fetchRoles(session, swig);
  const acting = roles.find((role) => role.authority === authority.address);
  if (!acting) throw new Error(`${input.authority.name} holds no role`);
  const manage = { swig, payer: session.alice.signer, authority, actingRole: acting.id };
  const next = input.members ? addresses(input.members) : roles.map((role) => role.authority);
  return [
    ...next
      .filter((member) => roles.every((role) => role.authority !== member))
      .map((newAuthority) =>
        addAuthorityInstruction({ ...manage, newAuthority, actions: MEMBER_ACTIONS }),
      ),
    ...roles
      .filter((role) => !next.includes(role.authority))
      .map((role) => removeAuthorityInstruction({ ...manage, role: role.id })),
    await signInstruction({ swig, authority, role: acting.id, instructions }),
  ];
}

/** Creates the Swig account with its root role, id `0`. */
async function createSwigInstruction(input: {
  payer: TransactionSigner;
  id: ReadonlyUint8Array;
  authority: Address;
  actions: readonly SwigAction[];
}): Promise<Instruction> {
  const [swig, swigBump] = await swigAddress(input.id);
  const [wallet, walletBump] = await walletAddress(swig);
  return {
    programAddress: SWIG_PROGRAM_ADDRESS,
    accounts: [
      { address: swig, role: AccountRole.WRITABLE },
      signerMeta(input.payer, AccountRole.WRITABLE_SIGNER),
      { address: wallet, role: AccountRole.WRITABLE },
      { address: SYSTEM_PROGRAM_ADDRESS, role: AccountRole.READONLY },
    ],
    data: concat(
      u16.encode(CREATE_V1),
      // Type and byte length of the root authority.
      u16.encode(ED25519),
      u16.encode(addressBytes.fixedSize),
      Uint8Array.of(swigBump, walletBump),
      input.id,
      addressBytes.encode(input.authority),
      encodeActions(input.actions),
    ),
  };
}

type Manage = Readonly<{
  swig: Address;
  payer: TransactionSigner;
  authority: TransactionSigner;
  actingRole: number;
}>;
const signerMeta = (
  signer: TransactionSigner,
  role: AccountRole.READONLY_SIGNER | AccountRole.WRITABLE_SIGNER,
): AccountSignerMeta => ({ address: signer.address, role, signer });

/** Index of `authority` in `manageAccounts`, the last data byte. */
const MANAGE_AUTHORITY_INDEX = 3;
const manageAccounts = ({ swig, payer, authority }: Manage) => [
  { address: swig, role: AccountRole.WRITABLE },
  signerMeta(payer, AccountRole.WRITABLE_SIGNER),
  { address: SYSTEM_PROGRAM_ADDRESS, role: AccountRole.READONLY },
  signerMeta(authority, AccountRole.READONLY_SIGNER),
];

function addAuthorityInstruction(
  input: Manage & { newAuthority: Address; actions: readonly SwigAction[] },
): Instruction {
  const actions = encodeActions(input.actions);
  return {
    programAddress: SWIG_PROGRAM_ADDRESS,
    accounts: manageAccounts(input),
    data: concat(
      u16.encode(ADD_AUTHORITY_V1),
      // Byte lengths of the authority and of the actions, then the type.
      u16.encode(addressBytes.fixedSize),
      u16.encode(actions.length),
      u16.encode(ED25519),
      // Action count, padded to four bytes.
      Uint8Array.of(input.actions.length, 0, 0, 0),
      u32.encode(input.actingRole),
      addressBytes.encode(input.newAuthority),
      actions,
      Uint8Array.of(MANAGE_AUTHORITY_INDEX),
    ),
  };
}

function removeAuthorityInstruction(input: Manage & { role: number }): Instruction {
  return {
    programAddress: SWIG_PROGRAM_ADDRESS,
    accounts: manageAccounts(input),
    data: concat(
      u16.encode(REMOVE_AUTHORITY_V1),
      u16.encode(1),
      new Uint8Array(4),
      // Acting role, role to remove, then the index of `authority`.
      u32.encode(input.actingRole),
      u32.encode(input.role),
      Uint8Array.of(MANAGE_AUTHORITY_INDEX),
    ),
  };
}

/** Index of `authority` in the accounts of `signInstruction`. */
const SIGN_AUTHORITY_INDEX = 2;

/** `SignV2`. Swig runs `instructions` by CPI, the wallet address signs. */
async function signInstruction(input: {
  swig: Address;
  authority: TransactionSigner;
  role: number;
  instructions: readonly Instruction[];
}): Promise<Instruction> {
  // 1. Fixed accounts. `SIGN_AUTHORITY_INDEX` points at `authority`.
  const [wallet] = await walletAddress(input.swig);
  const accounts: AccountMeta[] = [
    { address: input.swig, role: AccountRole.WRITABLE },
    { address: wallet, role: AccountRole.WRITABLE },
    signerMeta(input.authority, AccountRole.READONLY_SIGNER),
  ];
  // 2. Each inner account joins the list once, with its strongest role.
  const indexOf = ({ address, role }: AccountMeta): number => {
    const found = accounts.findIndex((account) => account.address === address);
    const existing = accounts[found];
    if (!existing) return accounts.push({ address, role }) - 1;
    accounts[found] = { ...existing, role: mergeRoles(existing.role, role) };
    return found;
  };
  // 3. Compact inner instructions. A count, then for each one the program
  //    index, the account indexes with their count, and the sized data.
  const payload = concat(
    Uint8Array.of(input.instructions.length),
    ...input.instructions.flatMap((instruction) => {
      const programIndex = indexOf({
        address: instruction.programAddress,
        role: AccountRole.READONLY,
      });
      const indexes = (instruction.accounts ?? []).map(indexOf);
      const data = instruction.data ?? new Uint8Array();
      return [
        Uint8Array.of(programIndex, indexes.length, ...indexes),
        u16.encode(data.length),
        data,
      ];
    }),
  );
  if (accounts.length > MAX_INNER_ACCOUNTS) throw new RangeError("inner account count");
  // 4. Clear the signer role of the wallet PDA. Only the CPI signs for it.
  return {
    programAddress: SWIG_PROGRAM_ADDRESS,
    accounts: accounts.map((account) =>
      account.address === wallet ? { address: wallet, role: AccountRole.WRITABLE } : account,
    ),
    data: concat(
      u16.encode(SIGN_V2),
      u16.encode(payload.length),
      u32.encode(input.role),
      payload,
      Uint8Array.of(SIGN_AUTHORITY_INDEX),
    ),
  };
}

/**
 * Each action is type, data length and boundary, then the data. The
 * boundary is the end of the action, counted from the start of the list.
 */
function encodeActions(actions: readonly SwigAction[]): Uint8Array {
  let end = 0;
  return concat(
    ...actions.flatMap(({ permission, data }) => {
      end += ACTION_HEADER_SIZE + data.length;
      return [u16.encode(permission), u16.encode(data.length), u32.encode(end), data];
    }),
  );
}

/** Each role as its id and Ed25519 key. Throws on another authority type. */
async function fetchRoles({ rpc }: Session, swig: Address): Promise<Role[]> {
  // 1. A Swig account, by owner and discriminator.
  const account = await fetchEncodedAccount(rpc, swig, { commitment: "confirmed" });
  if (!account.exists || account.programAddress !== SWIG_PROGRAM_ADDRESS) {
    throw new Error(`${swig} is no Swig account`);
  }
  const header = headerDecoder.decode(account.data);
  if (header.discriminator !== SWIG_DISCRIMINATOR) throw new Error(`${swig} is no Swig account`);
  // 2. Walk the roles. The boundary of each role skips its actions.
  const roles: Role[] = [];
  let offset = headerDecoder.fixedSize;
  for (let index = 0; index < header.roleCount; index += 1) {
    const role = roleDecoder.decode(account.data, offset);
    const end = headerDecoder.fixedSize + role.boundary;
    if (role.authorityType !== ED25519 || end < offset + roleDecoder.fixedSize) {
      throw new Error(`role ${role.id} has no Ed25519 authority`);
    }
    roles.push({ id: role.id, authority: role.authority });
    offset = end;
  }
  return roles;
}
