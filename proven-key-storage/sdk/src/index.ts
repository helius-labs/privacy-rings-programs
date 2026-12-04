// Public surface of the package, one call for each role, the types those
// calls name, the record codec and the record address. The record checks and
// the chain reads stay internal.
export {
  type Proposal,
  type EncryptContext,
  closeKeyRecordInstructions,
  createKeyRecord,
  fetchCurrentKeyRecord,
  fetchProposedKeyRecord,
  publishKeyRecordInstructions,
  recoverRecordKeys,
  rotatedKeyRecord,
  withRecordKeys,
} from "./flow.js";
export { checkProposedInstructions } from "./check.js";
export {
  type KeyRecord,
  Refusal,
  type Stored,
  type Wallet,
  type RefusalCode,
  decodeKeyRecord,
  encodeKeyRecord,
} from "./record.js";
export {
  type HolderKey,
  type Opened,
  type Opener,
  type Secrets,
  type Witness,
  destroySecrets,
} from "./encryption.js";
export {
  type Prover,
  type ReadContext,
  type Rpc,
  STORAGE_PROGRAM_ADDRESS,
  closeKeyRecordReviewInstructions,
  closeKeyRecordUploadInstructions,
  recordAddress,
} from "./store.js";
