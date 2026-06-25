import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// Loads a keccak constraint-system vector (produced by the binius-keccak256
// `gen_vector` example) and packs the constraints into the wire format the
// DirectConstraintVerifier parses.

type Term = [number, number, number]; // [valueIndex, shiftVariant, amount]
interface RawAnd { a: Term[]; b: Term[]; c: Term[] }
interface RawMul { a: Term[]; b: Term[]; hi: Term[]; lo: Term[] }

export interface Vector {
  vv: bigint[];
  constants: bigint[];
  data: Uint8Array; // packed constraint blob
  digestOffset: number;
  digestHex: string;
  messageHex: string;
}

function pushU16(arr: number[], v: number) {
  arr.push((v >>> 8) & 0xff, v & 0xff);
}
function pushU32(arr: number[], v: number) {
  arr.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
}
function pushOperand(arr: number[], terms: Term[]) {
  pushU16(arr, terms.length);
  for (const [idx, variant, amount] of terms) {
    pushU32(arr, idx);
    arr.push(variant & 0xff, amount & 0xff);
  }
}

export function loadVector(name: string): Vector {
  const here = dirname(fileURLToPath(import.meta.url));
  const j = JSON.parse(readFileSync(resolve(here, name), "utf8"));

  const vv: bigint[] = j.value_vec.map((x: string) => BigInt(x));
  const constants: bigint[] = j.constants.map((x: string) => BigInt(x));

  const bytes: number[] = [];
  pushU32(bytes, j.and_constraints.length);
  pushU32(bytes, j.mul_constraints.length);
  for (const c of j.and_constraints as RawAnd[]) {
    pushOperand(bytes, c.a);
    pushOperand(bytes, c.b);
    pushOperand(bytes, c.c);
  }
  for (const c of j.mul_constraints as RawMul[]) {
    pushOperand(bytes, c.a);
    pushOperand(bytes, c.b);
    pushOperand(bytes, c.hi);
    pushOperand(bytes, c.lo);
  }

  return {
    vv,
    constants,
    data: new Uint8Array(bytes),
    digestOffset: j.digest_offset,
    digestHex: j.digest_hex,
    messageHex: j.message_hex,
  };
}
