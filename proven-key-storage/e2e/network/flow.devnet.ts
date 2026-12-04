/**
 * Runs the example scripts and the refusals on devnet, against the deployed
 * storage program and the real Squads and Swig programs. Needs a funded
 * payer, never runs by default.
 */

import { beforeAll } from "vitest";

import { type Session, connect } from "../../examples/common.js";
import { cases } from "../world.js";

let session: Session;
beforeAll(async () => {
  session = await connect();
});

cases(async () => session, 900_000);
