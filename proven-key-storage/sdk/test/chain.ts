// In-process chain for the tests. LiteSVM with the three programs, an RPC
// with the one method the SDK reads call, send helpers and the local prover.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { getRegisterInstructionAsync } from "@heliuslabs/spr/instructions";
import { USER_REGISTRY_PROGRAM_ID } from "@heliuslabs/spr/interface";
import { ShieldedKeypair } from "@heliuslabs/spr/keypair";
import { RECORD_PROGRAM_ADDRESS } from "@solana-program/record";
import {
  type Address,
  type ClientWithGetMinimumBalance,
  type Instruction,
  type InstructionPlan,
  type KeyPairSigner,
  type TransactionSigner,
  addSignersToInstruction,
  address,
  appendTransactionMessageInstructions,
  assertIsTransactionWithinSizeLimit,
  createRpc,
  createSolanaRpcApi,
  createTransactionMessage,
  createTransactionPlanner,
  flattenTransactionPlan,
  generateKeyPairSigner,
  getTransactionSize,
  isJsonRpcPayload,
  lamports,
  pipe,
  setTransactionMessageComputeUnitLimit,
  setTransactionMessageFeePayerSigner,
  setTransactionMessageLoadedAccountsDataSizeLimit,
  signTransactionMessageWithSigners,
} from "@solana/kit";
import { FailedTransactionMetadata, LiteSVM } from "litesvm";

import { type HolderKey, type Prover, type Rpc, STORAGE_PROGRAM_ADDRESS } from "../src/index.js";

const file = (path: string) => fileURLToPath(new URL(path, import.meta.url));
const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

/**
 * The prover binary of `just build`. It reads the record and the four secrets
 * as hex lines on stdin.
 */
export const prover: Prover = async (record, witness) => {
  const input = [
    Uint8Array.from(record),
    witness.viewing,
    witness.ephemeral,
    witness.nullifier,
    witness.previous,
  ];
  const proof = execFileSync(file("../../target/release/proven-key-storage-prove"), {
    input: input.map(toHex).join("\n"),
    stdio: ["pipe", "pipe", "ignore"],
  });
  // The prover logs ahead of the proof line.
  return Uint8Array.from(Buffer.from(proof.toString().trim().split("\n").at(-1)!, "hex"));
};

/** The maximum of one transaction. */
const COMPUTE_UNIT_LIMIT = 1_400_000;
/** Bytes of loaded account data, the maximum of one transaction. */
const LOADED_ACCOUNTS_DATA_SIZE_LIMIT = 64 * 1024 * 1024;

export type Person = Readonly<{ signer: KeyPairSigner; member: HolderKey }>;

/**
 * LiteSVM with the mainnet SPL Record and user registry binaries and the built
 * storage program.
 */
export class Chain {
  readonly svm = new LiteSVM();
  /** The commitment of each account read, in request order. */
  readonly commitments: unknown[] = [];

  constructor() {
    this.svm.addProgramFromFile(RECORD_PROGRAM_ADDRESS, file("../../fixtures/spl_record.so"));
    this.svm.addProgramFromFile(
      USER_REGISTRY_PROGRAM_ID,
      file("../../fixtures/spr_user_registry.so"),
    );
    this.svm.addProgramFromFile(
      STORAGE_PROGRAM_ADDRESS,
      file("../../target/deploy/proven_key_storage.so"),
    );
  }

  async wallet(): Promise<KeyPairSigner> {
    const signer = await generateKeyPairSigner();
    this.svm.airdrop(signer.address, lamports(10_000_000_000n));
    return signer;
  }

  /** A funded holder with its keys in the user registry. */
  async person(): Promise<Person> {
    const keypair = ShieldedKeypair.generate();
    const signer = await this.wallet();
    await this.send(
      signer,
      [
        await getRegisterInstructionAsync({
          owner: signer.address,
          nullifierPublicKey: keypair.nullifierPublicKey(),
          viewingPublicKey: keypair.viewingPublicKey().toBytes(),
        }),
      ],
      [signer],
    );
    return { signer, member: { holder: signer.address, key: keypair } };
  }

  /**
   * Serves `getAccountInfo` alone. The client default is `processed`, a read
   * with another commitment on the wire got it from the package.
   */
  get rpc(): Rpc {
    const api = createSolanaRpcApi({ defaultCommitment: "processed" });
    const transport = async <Response>({ payload }: { payload: unknown }) => {
      if (!isJsonRpcPayload(payload) || payload.method !== "getAccountInfo") {
        throw new Error("unsupported request");
      }
      const [account, config] = Array.isArray(payload.params) ? payload.params : [];
      const named = typeof config === "object" && config !== null && "commitment" in config;
      this.commitments.push(named ? config.commitment : undefined);
      const found = this.svm.getAccount(address(String(account)));
      const value = found.exists
        ? {
            data: [Buffer.from(found.data).toString("base64"), "base64"],
            executable: found.executable,
            lamports: found.lamports,
            owner: found.programAddress,
            space: found.data.length,
          }
        : null;
      return { jsonrpc: "2.0", id: 0, result: { context: { slot: 0 }, value } } as Response;
    };
    return createRpc({ api, transport });
  }

  get client(): ClientWithGetMinimumBalance {
    return {
      getMinimumBalance: async (space) =>
        lamports(this.svm.minimumBalanceForRentExemption(BigInt(space))),
    };
  }

  exists(account: Address): boolean {
    return this.svm.getAccount(account).exists;
  }

  balance(account: Address): bigint {
    return this.svm.getBalance(account) ?? 0n;
  }

  /**
   * Sends one transaction and returns its wire size. `signers` attach to each
   * instruction, the package builders attach none.
   */
  async send(
    feePayer: TransactionSigner,
    instructions: readonly Instruction[],
    signers: readonly TransactionSigner[] = [],
  ) {
    const message = pipe(
      template(feePayer),
      (message) => this.svm.setTransactionMessageLifetimeUsingLatestBlockhash(message),
      (message) =>
        appendTransactionMessageInstructions(
          instructions.map((instruction) => addSignersToInstruction([...signers], instruction)),
          message,
        ),
    );
    const transaction = await signTransactionMessageWithSigners(message);
    assertIsTransactionWithinSizeLimit(transaction);
    const result = this.svm.sendTransaction(transaction);
    // The next send gets a new blockhash.
    this.svm.expireBlockhash();
    if (result instanceof FailedTransactionMetadata) throw new Error(result.toString());
    return getTransactionSize(transaction);
  }

  /** Sends a plan as one transaction after another. */
  async run(feePayer: TransactionSigner, plan: InstructionPlan): Promise<void> {
    const planner = createTransactionPlanner({
      createTransactionMessage: () => template(feePayer),
    });
    for (const single of flattenTransactionPlan(await planner(plan))) {
      await this.send(feePayer, single.message.instructions);
    }
  }
}

/**
 * Fee payer and limits of each version 1 transaction. The message carries
 * both limits, and a transaction with one absent fails.
 */
const template = (feePayer: TransactionSigner) =>
  pipe(
    createTransactionMessage({ version: 1 }),
    (message) => setTransactionMessageFeePayerSigner(feePayer, message),
    (message) => setTransactionMessageComputeUnitLimit(COMPUTE_UNIT_LIMIT, message),
    (message) =>
      setTransactionMessageLoadedAccountsDataSizeLimit(LOADED_ACCOUNTS_DATA_SIZE_LIMIT, message),
  );
