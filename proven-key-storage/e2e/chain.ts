/**
 * In-process chain of the tests. LiteSVM with the programs loaded, behind
 * the session the example scripts run on.
 */

import { fileURLToPath } from "node:url";

import { type Rpc, STORAGE_PROGRAM_ADDRESS } from "@heliuslabs/proven-key-storage";
import { USER_REGISTRY_PROGRAM_ID } from "@heliuslabs/spr/interface";
import { RECORD_PROGRAM_ADDRESS } from "@solana-program/record";
import {
  type Address,
  type ClientWithGetMinimumBalance,
  address,
  appendTransactionMessageInstructions,
  assertIsTransactionWithinSizeLimit,
  createKeyPairSignerFromPrivateKeyBytes,
  createSolanaRpcFromTransport,
  generateKeyPairSigner,
  getAddressEncoder,
  getSignatureFromTransaction,
  isJsonRpcPayload,
  lamports,
  pipe,
  signTransactionMessageWithSigners,
} from "@solana/kit";
import {
  PROGRAM_ADDRESS as SQUADS_V4_PROGRAM_ADDRESS,
  accounts,
  getProgramConfigPda,
} from "@sqds/multisig-kit";
import { SMART_ACCOUNT_PROGRAM_ADDRESS, deriveProgramConfig } from "@sqds/smart-account-core";
import { FailedTransactionMetadata, LiteSVM } from "litesvm";

import { type Session, cast, localProver, sender, transactionMessage } from "../examples/common.js";
import { SWIG_PROGRAM_ADDRESS } from "../examples/helpers/swig.js";

/** Layout of the smart account program config, an account `open` forges. */
const PROGRAM_CONFIG_DISCRIMINATOR = [196, 210, 90, 231, 144, 149, 140, 63];
const PROGRAM_CONFIG_SIZE = 160;
const TREASURY_OFFSET = 64;

/** A path relative to the directory of the suite. */
const file = (path: string) => fileURLToPath(new URL(path, import.meta.url));

/** LiteSVM with the programs of the key flow and of each wallet. */
export class Chain {
  /** LiteSVM accepts the latest blockhash alone, a cluster also earlier ones. */
  readonly svm = new LiteSVM().withBlockhashCheck(false);

  private constructor() {
    const programs: [Address, string][] = [
      [RECORD_PROGRAM_ADDRESS, "../fixtures/spl_record.so"],
      [USER_REGISTRY_PROGRAM_ID, "../fixtures/spr_user_registry.so"],
      [STORAGE_PROGRAM_ADDRESS, "../target/deploy/proven_key_storage.so"],
      [SMART_ACCOUNT_PROGRAM_ADDRESS, "../fixtures/squads_smart_account.so"],
      [SQUADS_V4_PROGRAM_ADDRESS, "../fixtures/squads_v4.so"],
      [SWIG_PROGRAM_ADDRESS, "../fixtures/swig.so"],
    ];
    programs.forEach(([program, path]) => this.svm.addProgramFromFile(program, file(path)));
  }

  /** No instruction in the tests initializes a Squads program config. */
  static async open(): Promise<Chain> {
    const chain = new Chain();
    const treasury = (await generateKeyPairSigner()).address;
    chain.svm.airdrop(treasury, lamports(1_000_000_000n));
    const config = new Uint8Array(PROGRAM_CONFIG_SIZE);
    config.set(PROGRAM_CONFIG_DISCRIMINATOR);
    config.set(getAddressEncoder().encode(treasury), TREASURY_OFFSET);
    chain.svm.setAccount({
      address: await deriveProgramConfig(),
      data: config,
      executable: false,
      lamports: lamports(1_000_000_000n),
      programAddress: SMART_ACCOUNT_PROGRAM_ADDRESS,
      space: BigInt(PROGRAM_CONFIG_SIZE),
    });
    const [multisigConfig] = await getProgramConfigPda({});
    const data = Uint8Array.from(
      accounts.getProgramConfigEncoder().encode({
        authority: treasury,
        multisigCreationFee: 0n,
        treasury,
        reserved: new Uint8Array(64),
      }),
    );
    chain.svm.setAccount({
      address: multisigConfig,
      data,
      executable: false,
      lamports: lamports(1_000_000_000n),
      programAddress: SQUADS_V4_PROGRAM_ADDRESS,
      space: BigInt(data.length),
    });
    return chain;
  }

  /** A session of a new funded payer and its cast. */
  async session(): Promise<Session> {
    const seed = crypto.getRandomValues(new Uint8Array(32));
    const payer = await createKeyPairSignerFromPrivateKeyBytes(seed);
    this.svm.airdrop(payer.address, lamports(10_000_000_000n));
    return {
      ...cast(seed, payer),
      rpc: this.rpc,
      client: this.client,
      prover: localProver,
      ...sender(async (instructions) => {
        const transaction = await signTransactionMessageWithSigners(
          pipe(
            transactionMessage(payer),
            (message) => this.svm.setTransactionMessageLifetimeUsingLatestBlockhash(message),
            (message) => appendTransactionMessageInstructions(instructions, message),
          ),
        );
        // LiteSVM accepts a transaction over the packet size.
        assertIsTransactionWithinSizeLimit(transaction);
        return async () => {
          const result = this.svm.sendTransaction(transaction);
          // The next send gets a new blockhash.
          this.svm.expireBlockhash();
          if (result instanceof FailedTransactionMetadata) throw new Error(result.toString());
          return getSignatureFromTransaction(transaction);
        };
      }),
    };
  }

  /** Serves `getAccountInfo` alone, the one call the flow makes. */
  get rpc(): Rpc {
    return createSolanaRpcFromTransport(async <Response>({ payload }: { payload: unknown }) => {
      if (!isJsonRpcPayload(payload) || payload.method !== "getAccountInfo") {
        throw new Error("unsupported request");
      }
      const [account] = Array.isArray(payload.params) ? payload.params : [];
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
    });
  }

  get client(): ClientWithGetMinimumBalance {
    return {
      getMinimumBalance: async (space) =>
        lamports(this.svm.minimumBalanceForRentExemption(BigInt(space))),
    };
  }
}
