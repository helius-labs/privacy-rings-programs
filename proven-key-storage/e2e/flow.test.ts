/** Runs the example scripts and the refusals on each wallet, in process. */

import { initializePoseidon } from "@heliuslabs/spr/keypair";
import { getTransferSolInstruction } from "@solana-program/system";
import { createNoopSigner } from "@solana/kit";
import { accounts, getVaultPda, instructions as squads } from "@sqds/multisig-kit";
import { beforeAll, expect, it } from "vitest";

import {
  createMultisig,
  storeVaultTransaction,
  storedInstructions,
} from "../examples/helpers/squads-v4.js";
import { Chain } from "./chain.js";
import { cases } from "./world.js";

beforeAll(initializePoseidon);

const open = async () => (await Chain.open()).session();

cases(open, 300_000);

it("reads back a stored Squads v4 transaction of the first vault with no ephemeral signer alone", async () => {
  const session = await open();
  const { alice, bob, carol } = session;
  const multisig = await createMultisig(session, [alice, bob, carol]);
  const transfer = async (vaultIndex: number) => {
    const [vault] = await getVaultPda({ multisigPda: multisig, index: vaultIndex });
    return {
      payerKey: vault,
      instructions: [
        getTransferSolInstruction({
          source: createNoopSigner(vault),
          destination: alice.signer.address,
          amount: 1n,
        }),
      ],
    };
  };
  // 1. The transaction the helper stores reads back as the same list.
  const { instructions } = await transfer(0);
  const first = await storeVaultTransaction(session, { multisig, creator: alice, instructions });
  const stored = await storedInstructions(session, { multisig, transactionIndex: first });
  expect(stored.map(({ programAddress, data }) => ({ programAddress, data }))).toEqual(
    instructions.map(({ programAddress, data }) => ({ programAddress, data })),
  );
  // 2. A signer key that no approver compare shows, here in a second
  //    instruction.
  const extra = getTransferSolInstruction({
    source: createNoopSigner(bob.signer.address),
    destination: alice.signer.address,
    amount: 1n,
  });
  const signed = await storeVaultTransaction(session, {
    multisig,
    creator: alice,
    instructions: [...instructions, extra],
  });
  await expect(storedInstructions(session, { multisig, transactionIndex: signed })).rejects.toThrow(
    "a signer other than the vault",
  );
  // 3. The second vault, then an ephemeral signer.
  for (const [vaultIndex, ephemeralSigners, refusal] of [
    [1, 0, "another vault"],
    [0, 1, "an ephemeral signer"],
  ] as const) {
    const { data } = await accounts.fetchMultisig(session.rpc, multisig);
    const transactionIndex = data.transactionIndex + 1n;
    await session.send([
      await squads.vaultTransactionCreate({
        multisigPda: multisig,
        transactionIndex,
        creator: alice.signer,
        vaultIndex,
        ephemeralSigners,
        transactionMessage: await transfer(vaultIndex),
      }),
    ]);
    await expect(storedInstructions(session, { multisig, transactionIndex })).rejects.toThrow(
      refusal,
    );
  }
});
