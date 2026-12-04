/**
 * The review copy of a proposal, the way the approvers get the record bytes.
 * It is on chain ahead of the vote, and only a current holder opens the copy
 * of a rotation.
 */

import assert from "node:assert/strict";

import {
  type Proposal,
  closeKeyRecordReviewInstructions,
  fetchProposedKeyRecord,
} from "@heliuslabs/proven-key-storage";
import type { Address } from "@solana/kit";

import { type Member, type Session, holderKey, sendPlan } from "../common.js";

/** Uploader. Writes the review copy to chain, ahead of the approval. */
export async function sendReview(session: Session, { review, upload }: Proposal): Promise<void> {
  assert.ok(review, "a create with a supplied nullifier secret has no review copy");
  const signatures = await sendPlan(session, review);
  console.log(`wrote the review copy of ${upload}: ${signatures.join(" ")}`);
}

/**
 * Approver. Reads the record bytes from the review copy with its own key.
 * The upload address and the proof are public parts of the `publish`
 * instruction it is asked to approve.
 */
export async function reviewedProposal(
  session: Session,
  input: Readonly<{
    vault: Address;
    approver: Member;
    proposal: Pick<Proposal, "upload" | "proof">;
    floor?: number;
  }>,
): Promise<Pick<Proposal, "record" | "upload" | "proof">> {
  const { vault, approver, floor = 0 } = input;
  const { upload, proof } = input.proposal;
  const member = holderKey(approver);
  const record = await fetchProposedKeyRecord(session, { vault, floor, upload, member });
  console.log(`${approver.name} read the record bytes from the review copy`);
  return { record, upload, proof };
}

/** Uploader. Closes the review account and gets its rent back. */
export async function closeReview(session: Session, { upload }: Proposal): Promise<void> {
  const uploader = session.alice.signer;
  const close = await closeKeyRecordReviewInstructions({ upload, uploader });
  console.log(`closed the review copy of ${upload}: ${await session.send(close)}`);
}
