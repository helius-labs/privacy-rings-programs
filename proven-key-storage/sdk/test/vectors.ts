// Shared test vectors, decoded once for both suites.
import { readFileSync } from "node:fs";

import { ViewingKey } from "@heliuslabs/spr/keypair";
import { type Address, getAddressDecoder } from "@solana/kit";

import { type KeyRecord, decodeKeyRecord } from "../src/record.js";
import type { Holder, HolderKey } from "../src/encryption.js";

type Encrypted = { record: string; viewingSecret: string };
const raw = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8")) as {
  holders: { address: string; viewingSecret: string }[];
  nullifierSecret: string;
  create: Encrypted;
  belowSignBound: string;
  rotation: Encrypted;
};

export const hex = (text: string) => Uint8Array.from(Buffer.from(text, "hex"));
export const address = (text: string): Address => getAddressDecoder().decode(hex(text));
type Secret = Parameters<typeof ViewingKey.fromBytes>[0];

/**
 * Records from the Rust reference encryptor, the same bytes the circuit
 * proves.
 */
export const vectors = {
  holders: raw.holders.map((holder) => ({
    address: address(holder.address),
    key: () => ViewingKey.fromBytes(hex(holder.viewingSecret) as Secret),
  })),
  nullifierSecret: hex(raw.nullifierSecret),
  belowSignBound: hex(raw.belowSignBound),
  create: {
    bytes: hex(raw.create.record),
    viewingSecret: hex(raw.create.viewingSecret),
  },
  rotation: {
    bytes: hex(raw.rotation.record),
    viewingSecret: hex(raw.rotation.viewingSecret),
  },
};

export const create = (): KeyRecord => decodeKeyRecord(vectors.create.bytes);
export const rotation = (): KeyRecord => decodeKeyRecord(vectors.rotation.bytes);

export const holderKey = (holder: (typeof vectors.holders)[0]): HolderKey => ({
  holder: holder.address,
  key: holder.key(),
});

/** The first `count` vector holders as `encryptRecord` input. */
export function holderList(count: number): Holder[] {
  return vectors.holders.slice(0, count).map((holder) => ({
    holder: holder.address,
    viewingPubkey: holder.key().publicKey().toBytes(),
  }));
}
