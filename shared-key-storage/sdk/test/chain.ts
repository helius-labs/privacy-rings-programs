/**
 * A LiteSVM chain for the storage tests, loaded with the Record program
 * binary dumped from mainnet (`test/fixtures/`).
 */
import { fileURLToPath } from "node:url";
import {
  addSignersToInstruction,
  appendTransactionMessageInstructions,
  createTransactionMessage,
  generateKeyPairSigner,
  getTransactionEncoder,
  lamports,
  pipe,
  setTransactionMessageFeePayerSigner,
  signTransactionMessageWithSigners,
  type Address,
  type Instruction,
  type KeyPairSigner,
  type TransactionSigner,
} from "@solana/kit";
import { FailedTransactionMetadata, LiteSVM } from "litesvm";
import { type RecordUpload, type StorageRpc } from "../src/record/storage.js";
import { RECORD_PROGRAM_ADDRESS } from "../src/record/program.js";

export const RECORD_PROGRAM_BINARY_PATH = fixturePath("spl_record.so");
/** The fee of a transaction with one signature. */
export const SINGLE_SIGNATURE_FEE_LAMPORTS = 5000n;
const transactionEncoder = getTransactionEncoder();

function fixturePath(name: string): string {
  return fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
}

/** A LiteSVM with the mainnet Record binary. */
export class Chain {
  readonly svm = new LiteSVM();

  constructor() {
    this.svm.addProgramFromFile(
      RECORD_PROGRAM_ADDRESS,
      RECORD_PROGRAM_BINARY_PATH,
    );
  }

  async createFundedSigner(sol = 10n): Promise<KeyPairSigner> {
    const signer = await generateKeyPairSigner();
    this.svm.airdrop(signer.address, lamports(sol * 1_000_000_000n));
    return signer;
  }

  /** `StorageRpc` reading this chain's accounts. */
  get rpc(): StorageRpc {
    const svm = this.svm;
    return {
      getAccountInfo: (accountAddress: Address) => ({
        send: async () => {
          const account = svm.getAccount(accountAddress);
          return {
            context: { slot: 0n },
            value: account.exists
              ? {
                  data: [
                    Buffer.from(account.data).toString("base64"),
                    "base64",
                  ],
                  executable: account.executable,
                  lamports: account.lamports,
                  owner: account.programAddress,
                  space: BigInt(account.data.length),
                }
              : null,
          };
        },
      }),
    } as unknown as StorageRpc;
  }

  balance(accountAddress: Address): bigint {
    return this.svm.getBalance(accountAddress) ?? 0n;
  }

  exists(accountAddress: Address): boolean {
    return this.svm.getAccount(accountAddress).exists;
  }

  /** The account's data; fails if it does not exist. */
  accountData(accountAddress: Address): Uint8Array {
    const account = this.svm.getAccount(accountAddress);
    if (!account.exists) throw new Error(`${accountAddress} does not exist`);
    return account.data;
  }

  /** Signs with `feePayer` plus `signers` and returns the wire size. */
  async send(
    feePayer: TransactionSigner,
    instructions: readonly Instruction[],
    signers: readonly TransactionSigner[] = [],
  ): Promise<number> {
    const message = pipe(
      createTransactionMessage({ version: 0 }),
      (message) => setTransactionMessageFeePayerSigner(feePayer, message),
      (message) =>
        this.svm.setTransactionMessageLifetimeUsingLatestBlockhash(message),
      (message) =>
        appendTransactionMessageInstructions(
          instructions.map((instruction) =>
            addSignersToInstruction([...signers], instruction),
          ),
          message,
        ),
    );
    const transaction = await signTransactionMessageWithSigners(message);
    const transactionResult = this.svm.sendTransaction(transaction);
    if (transactionResult instanceof FailedTransactionMetadata) {
      throw new Error(`transaction failed: ${transactionResult.toString()}`);
    }
    this.svm.expireBlockhash();
    return transactionEncoder.encode(transaction).length;
  }

  async sendRecordUpload(
    payer: KeyPairSigner,
    recordUpload: RecordUpload,
    transactionCount = recordUpload.transactions.length,
  ): Promise<void> {
    for (const instructions of recordUpload.transactions.slice(
      0,
      transactionCount,
    )) {
      await this.send(payer, instructions);
    }
  }
}

export function recordBytes(length: number, seed = 1): Uint8Array {
  return Uint8Array.from({ length }, (_, index) => (index * 31 + seed) % 251);
}
