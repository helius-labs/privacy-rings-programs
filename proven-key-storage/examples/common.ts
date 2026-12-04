/**
 * What the example scripts share. The session, the cast, the send helpers,
 * the local prover and the steps each wallet runs the same way.
 * A product has one device per person. Here one process plays each person,
 * and their keys come from the secret key of the payer.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

import {
  type HolderKey,
  type Proposal,
  type Prover,
  type Rpc,
  type Wallet,
  checkProposedInstructions,
  publishKeyRecordInstructions,
  withRecordKeys,
} from "@heliuslabs/proven-key-storage";
import { createSprClient } from "@heliuslabs/spr";
import { SignedTeePolicy, type SprClient } from "@heliuslabs/spr/client";
import { getRegisterInstructionAsync } from "@heliuslabs/spr/instructions";
import {
  type Bytes32,
  ShieldedKeypair,
  SigningKey,
  initializePoseidon,
} from "@heliuslabs/spr/keypair";
import { fetchUserRecord } from "@heliuslabs/spr/wallet";
import { getTransferSolInstruction } from "@solana-program/system";
import {
  type Address,
  type ClientWithGetMinimumBalance,
  type GetMultipleAccountsApi,
  type GetTransactionApi,
  type Instruction,
  type InstructionPlan,
  type Rpc as ClusterRpc,
  type RpcTransport,
  SOLANA_ERROR__RPC__TRANSPORT_HTTP_ERROR,
  type Signature,
  type TransactionSigner,
  address,
  appendTransactionMessageInstructions,
  assertIsTransactionWithinSizeLimit,
  bytesEqual,
  createClientWithGetMinimumBalanceFromRpc,
  createDefaultRpcTransport,
  createKeyPairSignerFromBytes,
  createSolanaRpcFromTransport,
  createTransactionMessage,
  createTransactionPlanner,
  fetchEncodedAccount,
  flattenTransactionPlan,
  getBase64EncodedWireTransaction,
  getSignatureFromTransaction,
  isSolanaError,
  pipe,
  setTransactionMessageComputeUnitLimit,
  setTransactionMessageFeePayerSigner,
  setTransactionMessageLifetimeUsingBlockhash,
  setTransactionMessageLoadedAccountsDataSizeLimit,
  signTransactionMessageWithSigners,
} from "@solana/kit";

/**
 * The auditor reads the shared viewing key, each earlier key and the
 * nullifier secret, and is no wallet member. Only the check of the approvers
 * keeps it in the record, the program does not. `false` turns it off.
 */
export const AUDITOR = true;
/** Lamports for the rent the vault pays at a publication. */
export const VAULT_SOL = 20_000_000n;

const HELIUS_HOST = "helius-rpc.com";
const DEVNET_GENESIS = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
/** The maximum of one transaction. */
const COMPUTE_UNIT_LIMIT = 1_400_000;
/** Bytes of loaded account data, the maximum of one transaction. */
const LOADED_ACCOUNTS_DATA_SIZE_LIMIT = 64 * 1024 * 1024;
const POLL_MILLISECONDS = 500;
const RATE_LIMIT_ATTEMPTS = 8;
const RATE_LIMIT_PAUSE_MILLISECONDS = 2_000;

/** One person of the examples, with the name the scripts print. */
export type Member = Readonly<{
  name: string;
  signer: TransactionSigner;
  /** Its viewing key is in the user registry and opens a record entry. */
  keypair: ShieldedKeypair;
}>;

/**
 * Alice is the payer. Bob and Carol are wallet members from the start, and a
 * rotation swaps Carol and Dave.
 */
export type Cast = Readonly<Record<"alice" | "bob" | "carol" | "dave" | "auditor", Member>>;

/**
 * What a script runs on. `rpc`, `client` and `send` are the seam to the
 * chain, a cluster in a script and an in-process chain in a test.
 */
export type Session = Cast &
  Readonly<{
    rpc: Rpc;
    client: ClientWithGetMinimumBalance;
    /** Sees every secret of a record it proves. */
    prover: Prover;
    /**
     * One version 1 transaction, paid by Alice and signed by each signer the
     * instructions carry. Resolves when it is confirmed.
     */
    send(instructions: readonly Instruction[]): Promise<Signature>;
    /**
     * Signs the transaction of `send` and sends nothing. The returned call
     * sends it, and fails after the end of its blockhash.
     */
    sign(instructions: readonly Instruction[]): Promise<() => Promise<Signature>>;
    /** The shielded pool client, present after `connect({ spend: true })`. */
    spr?: SprClient;
    /** The transaction reads of a cluster, absent on an in-process chain. */
    history?: ClusterRpc<GetTransactionApi & GetMultipleAccountsApi>;
  }>;

/**
 * Connects to the devnet node at `SOLANA_RPC_URL` and loads the payer from
 * `PAYER_KEYPAIR`, or from the default keypair of the Solana CLI. `spend`
 * also connects the shielded pool client and attests its prover.
 */
export async function connect({ spend = false } = {}): Promise<Session> {
  const url = process.env["SOLANA_RPC_URL"]?.trim();
  if (!url) throw new Error("set SOLANA_RPC_URL to a devnet RPC URL");
  // The pool indexer and prover are behind the Helius RPC hosts alone. No
  // error here carries the URL, it holds an API key.
  const endpoint = URL.canParse(url) ? new URL(url) : undefined;
  const helius =
    endpoint?.protocol === "https:" &&
    (endpoint.hostname === HELIUS_HOST || endpoint.hostname.endsWith(`.${HELIUS_HOST}`));
  if (spend && !helius) {
    throw new Error("a spend needs a Helius devnet URL in SOLANA_RPC_URL");
  }
  const rpc = createSolanaRpcFromTransport(patient(url));
  // The deployed storage program has a test verifying key, on devnet alone.
  if ((await rpc.getGenesisHash().send()) !== DEVNET_GENESIS) {
    throw new Error("SOLANA_RPC_URL is not a devnet node");
  }
  await initializePoseidon();
  const path = process.env["PAYER_KEYPAIR"]?.trim() || "~/.config/solana/id.json";
  const parsed = JSON.parse(
    await readFile(path.replace(/^~(?=\/)/, homedir()), "utf8"),
  ) as number[];
  const secret = Uint8Array.from(parsed);
  parsed.fill(0);
  try {
    const payer = await createKeyPairSignerFromBytes(secret);
    // A keypair file holds the 32 byte seed, then the public key.
    const people = cast(secret.subarray(0, 32), payer);
    return {
      ...people,
      ...(spend && { spr: await poolClient(url) }),
      rpc,
      history: rpc,
      client: createClientWithGetMinimumBalanceFromRpc(rpc),
      prover: localProver,
      ...sender(async (instructions) => {
        const { value: lifetime } = await rpc.getLatestBlockhash().send();
        const transaction = await signTransactionMessageWithSigners(
          pipe(
            transactionMessage(payer),
            (message) => setTransactionMessageLifetimeUsingBlockhash(lifetime, message),
            (message) => appendTransactionMessageInstructions(instructions, message),
          ),
        );
        assertIsTransactionWithinSizeLimit(transaction);
        const signature = getSignatureFromTransaction(transaction);
        return async () => {
          await rpc
            .sendTransaction(getBase64EncodedWireTransaction(transaction), {
              encoding: "base64",
              preflightCommitment: "confirmed",
            })
            .send();
          // Poll to the confirmed status, or to the end of the blockhash.
          for (;;) {
            const { value } = await rpc.getSignatureStatuses([signature]).send();
            const status = value[0];
            if (status?.err) {
              throw new Error(`${signature} failed`, { cause: status.err });
            }
            if (status?.confirmationStatus && status.confirmationStatus !== "processed") {
              return signature;
            }
            const height = await rpc.getBlockHeight({ commitment: "confirmed" }).send();
            if (height > lifetime.lastValidBlockHeight) throw new Error(`${signature} expired`);
            await sleep(POLL_MILLISECONDS);
          }
        };
      }),
    };
  } finally {
    secret.fill(0);
  }
}

/** `send` and `sign` of a session, from its `sign`. */
export const sender = (sign: Session["sign"]): Pick<Session, "send" | "sign"> => ({
  sign,
  send: async (instructions) => (await sign(instructions))(),
});

async function poolClient(solanaRpcUrl: string): Promise<SprClient> {
  const client = await createSprClient({
    solanaRpcUrl,
    proverTee: SignedTeePolicy.forNetwork("devnet"),
    proofDataSource: "prover",
  });
  await client.attestProver();
  await client.checkProverProvingKeys();
  return client;
}

/**
 * A transport that waits and sends again when the node answers 429. A
 * repeated send of one signed transaction is safe.
 */
function patient(url: string): RpcTransport {
  const transport = createDefaultRpcTransport({ url });
  return async <Response>(request: Parameters<RpcTransport>[0]): Promise<Response> => {
    for (let attempt = 1; ; attempt += 1) {
      try {
        return await transport<Response>(request);
      } catch (failure) {
        const limited =
          isSolanaError(failure, SOLANA_ERROR__RPC__TRANSPORT_HTTP_ERROR) &&
          failure.context.statusCode === 429;
        if (!limited || attempt === RATE_LIMIT_ATTEMPTS) throw failure;
        await sleep(attempt * RATE_LIMIT_PAUSE_MILLISECONDS);
      }
    }
  };
}

/**
 * The cast of `seed`, the secret key seed of `payer`. Alice has the keys of
 * the seed, each other person the keys of `sha256(seed || label)`.
 */
export function cast(seed: Uint8Array, payer: TransactionSigner): Cast {
  const keypairOf = (secret: Uint8Array) =>
    ShieldedKeypair.fromKeypair(SigningKey.fromEd25519Bytes(Uint8Array.from(secret) as Bytes32));
  const derived = (name: string): Member => {
    const secret = createHash("sha256")
      .update(seed)
      .update(`proven-key-storage example member ${name}`)
      .digest();
    try {
      const keypair = keypairOf(secret);
      return { name, signer: keypair.toSolanaSigner(), keypair };
    } finally {
      secret.fill(0);
    }
  };
  const alice = { name: "Alice", signer: payer, keypair: keypairOf(seed) };
  assert.equal(alice.keypair.toSolanaSigner().address, payer.address);
  return {
    alice,
    bob: derived("Bob"),
    carol: derived("Carol"),
    dave: derived("Dave"),
    auditor: derived("Auditor"),
  };
}

/**
 * Fee payer and limits of each version 1 transaction. The message carries
 * both limits, and a transaction with one absent fails.
 */
export const transactionMessage = (feePayer: TransactionSigner) =>
  pipe(
    createTransactionMessage({ version: 1 }),
    (message) => setTransactionMessageFeePayerSigner(feePayer, message),
    (message) => setTransactionMessageComputeUnitLimit(COMPUTE_UNIT_LIMIT, message),
    (message) =>
      setTransactionMessageLoadedAccountsDataSizeLimit(LOADED_ACCOUNTS_DATA_SIZE_LIMIT, message),
  );

/** Sends `plan` as the transactions the planner cuts it into, in order. */
export async function sendPlan(session: Session, plan: InstructionPlan): Promise<Signature[]> {
  const planner = createTransactionPlanner({
    createTransactionMessage: () => transactionMessage(session.alice.signer),
  });
  const signatures: Signature[] = [];
  for (const { message } of flattenTransactionPlan(await planner(plan))) {
    signatures.push(await session.send(message.instructions));
  }
  return signatures;
}

/**
 * The prover binary of `just build`, on the machine of the creator or the
 * rotator. It reads the record and the four secrets as hex lines on stdin.
 * The hex text of the secrets stays in memory until the runtime frees it.
 */
export const localProver: Prover = async (record, witness) => {
  const input = [
    Uint8Array.from(record),
    witness.viewing,
    witness.ephemeral,
    witness.nullifier,
    witness.previous,
  ];
  const output = execFileSync(
    fileURLToPath(new URL("../target/release/proven-key-storage-prove", import.meta.url)),
    {
      // A view, so no second copy of a secret outlives the call.
      input: input
        .map(({ buffer, byteOffset, length }) =>
          Buffer.from(buffer, byteOffset, length).toString("hex"),
        )
        .join("\n"),
      stdio: ["pipe", "pipe", "ignore"],
    },
  );
  // The prover logs ahead of the proof line.
  return Uint8Array.from(Buffer.from(output.toString().trim().split("\n").at(-1)!, "hex"));
};

/** True in the file Node runs, false in a file a test imports. */
export const runsDirectly = (url: string) => process.argv[1] === fileURLToPath(url);

/** The one argument of a script, the address `create` printed. */
export function addressArgument(script: string, name: string): Address {
  const [value] = process.argv.slice(2);
  if (value === undefined) throw new Error(`run npm run ${script} <${name}>`);
  return address(value);
}

export const addresses = (people: readonly Member[]) => people.map(({ signer }) => signer.address);
export const holderKey = ({ signer, keypair }: Member): HolderKey => ({
  holder: signer.address,
  key: keypair,
});
/**
 * The members of a wallet with the signer set `signers`. Refuses a signer
 * other than Alice, Bob, Carol and Dave, the auditor included.
 */
export function membersAmong(
  { alice, bob, carol, dave }: Cast,
  signers: readonly Address[],
): Member[] {
  const members = [alice, bob, carol, dave].filter(({ signer }) =>
    signers.includes(signer.address),
  );
  assert.equal(members.length, signers.length, "the wallet has a signer outside the cast");
  return members;
}

/**
 * Who leaves and who joins at a rotation of the wallet with the members
 * `current`. Refuses a wallet other than Alice, Bob and one of Carol and Dave.
 */
export function swap({ alice, bob, carol, dave }: Cast, current: readonly Member[]) {
  const [leaving, joining] = current.includes(carol) ? [carol, dave] : [dave, carol];
  assert.deepEqual(
    addresses(current).sort(),
    addresses([alice, bob, leaving]).sort(),
    "the wallet is not one of `create`",
  );
  console.log(`${leaving.name} leaves, ${joining.name} joins`);
  return { joining, members: [alice, bob, joining] };
}

/**
 * Who the record is encrypted to. The wallet members, and the auditor while
 * `AUDITOR` is on. A membership change of the wallet takes `members` alone.
 */
export const recipients = ({ auditor }: Cast, members: readonly Member[]): Member[] =>
  AUDITOR ? [...members, auditor] : [...members];
/** The holder set of the record of a wallet with `members`. */
export const recordHolders = (cast: Cast, members: readonly Member[]) =>
  addresses(recipients(cast, members));

/**
 * Registers the viewing key of `member` in the user registry unless it is
 * there. The package encrypts to the registered key of each recipient.
 */
export async function ensureRegistered(session: Session, member: Member): Promise<void> {
  const getAccount = async (account: Address) => {
    const found = await fetchEncodedAccount(session.rpc, account, { commitment: "confirmed" });
    if (!found.exists) return undefined;
    return { ...found, owner: found.programAddress, data: Uint8Array.from(found.data) };
  };
  const owner = member.signer.address;
  const viewingPublicKey = member.keypair.viewingPublicKey().toBytes();
  const registered = await fetchUserRecord({ rpc: { getAccount }, owner });
  if (registered) {
    assert.ok(
      bytesEqual(registered.viewingPublicKey, viewingPublicKey),
      `${member.name} has another registered viewing key`,
    );
    return;
  }
  const register = await getRegisterInstructionAsync({
    owner: member.signer,
    payer: session.alice.signer,
    nullifierPublicKey: member.keypair.nullifierPublicKey(),
    viewingPublicKey,
  });
  console.log(`registered ${member.name} ${owner}: ${await session.send([register])}`);
}

/** Alice funds the vault, the payer of each publication. */
export async function fundVault(session: Session, vault: Address): Promise<void> {
  const transfer = getTransferSolInstruction({
    source: session.alice.signer,
    destination: vault,
    amount: VAULT_SOL,
  });
  console.log(`funded the vault ${vault}: ${await session.send([transfer])}`);
}

/** What an approver needs of a proposal, the record bytes from its own read. */
type Proposed = Pick<Proposal, "record" | "upload" | "proof">;
type Publishing = Readonly<{
  vault: Address;
  /** The wallet behind the vault, the program checks its signers. */
  wallet: Wallet;
  /** The wallet members after the publication. */
  members: readonly Member[];
  proposal: Proposed;
}>;

/**
 * The publication of `proposal`, built from its record bytes. The package
 * refuses a record with holders other than `members` and the auditor. The
 * one place of the examples with the inputs of a publication.
 */
export function publication(
  session: Session,
  { vault, wallet, members, proposal, approver }: Publishing & Readonly<{ approver?: Member }>,
): Promise<Instruction[]> {
  const { record, upload, proof } = proposal;
  return publishKeyRecordInstructions(session, {
    vault,
    wallet,
    holders: recordHolders(session, members),
    record,
    upload,
    proof,
    approver: approver && holderKey(approver),
  });
}

/**
 * Approvers. Each one builds the publication again from the record bytes
 * with its own key, and refuses unless `proposed`, the instructions it is
 * asked to approve, are the same list.
 */
export async function approve(
  session: Session,
  input: Publishing & Readonly<{ approvers: readonly Member[]; proposed: readonly Instruction[] }>,
): Promise<void> {
  for (const approver of input.approvers) {
    const rebuilt = await publication(session, { ...input, approver });
    checkProposedInstructions({ rebuilt, proposed: input.proposed });
    console.log(`${approver.name} checked the record bytes and the proposed instructions`);
  }
}

/**
 * Uploader. Writes the record bytes to chain. Run it only after the
 * approval, each listed holder opens the bytes from chain from here on.
 */
export async function uploadRecord(session: Session, proposal: Proposal): Promise<void> {
  const signatures = await sendPlan(session, proposal.plan);
  console.log(`uploaded the record to ${proposal.upload}: ${signatures.join(" ")}`);
}

/**
 * Each recipient recovers the keys from the current record, and each other
 * person of the cast has no entry. Returns the epoch, the floor of the next
 * read. A record with holders other than the recipients refuses.
 */
export async function recoverAll(
  session: Session,
  {
    vault,
    members,
    floor = 0,
  }: Readonly<{ vault: Address; members: readonly Member[]; floor?: number }>,
): Promise<number> {
  const holders = recordHolders(session, members);
  const { alice, bob, carol, dave, auditor } = session;
  let epoch = floor;
  for (const person of [alice, bob, carol, dave, auditor]) {
    const reading = { vault, holders, floor, member: holderKey(person) };
    if (!holders.includes(person.signer.address)) {
      await assert.rejects(
        withRecordKeys(session, reading, () => {}),
        { code: "NoEntry" },
      );
      console.log(`${person.name} has no entry and recovers nothing`);
      continue;
    }
    // `use` gets the keys and keeps none. The package destroys them after it.
    const recovered = await withRecordKeys(
      session,
      reading,
      ({ secrets }) => secrets.history.length + 1,
    );
    epoch = recovered.epoch;
    console.log(
      `${person.name} recovered epoch ${epoch}: the nullifier key and ${recovered.result} viewing key(s)`,
    );
  }
  return epoch;
}
