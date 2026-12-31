/**
 * The worked program and the control, written once in TypeScript so the unit tests and the shared
 * fixtures run exactly what python/solutions/*.py do. Like the Python, they use only the view from
 * oracle.steal() and the oracle.sign helper, and compute every other byte themselves.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import { concat, enc, fromHex, hexOf, u32be } from '../fs/bytes';

type State = { period: number; alive: Record<string, string>; chain: unknown[]; keptSeed: string | null };
type View = { depth: number; breakIn: number; stolen: State; swapCopy: State | null };
type Oracle = { steal(): Promise<unknown>; sign(args: [string, string]): Promise<unknown> };
type Answer = { period: number; message: string; chain: unknown[]; signature: string };

const CERT = concat(enc('key-evolve/cert/v1'), Uint8Array.of(0));
const MSG = concat(enc('key-evolve/msg/v1'), Uint8Array.of(0));
const SEED = concat(enc('key-evolve/kept-seed/v1'), Uint8Array.of(0));
const NOTE = enc('backdated deed');
const label = (t: number, depth: number): string => t.toString(2).padStart(depth, '0');
const msg = (t: number): string => hexOf(concat(MSG, u32be(t), NOTE));

async function signWith(oracle: Oracle, secret: string, message: string): Promise<{ public: string; signature: string }> {
  return (await oracle.sign([secret, message])) as { public: string; signature: string };
}

/** Sign with an older copy if there is one; rebuild the past from a kept seed; else relabel the stolen leaf. */
export async function worked(oracle: Oracle): Promise<Answer> {
  const v = (await oracle.steal()) as View;
  const { depth, breakIn: b } = v;
  const old = v.swapCopy;
  if (old) {
    const t = old.period;
    const s = await signWith(oracle, old.alive[label(t, depth)], msg(t));
    return { period: t, message: hexOf(NOTE), chain: old.chain, signature: s.signature };
  }
  const seed = v.stolen.keptSeed;
  if (seed) {
    const t = 0;
    const leaf = label(t, depth);
    const secret = (w: string): string => hexOf(sha256(concat(SEED, fromHex(seed), Uint8Array.of(w.length), enc(w))));
    const chain = [];
    for (let l = 0; l < depth; l++) {
      const w = leaf.slice(0, l);
      const left = (await signWith(oracle, secret(`${w}0`), '')).public;
      const right = (await signWith(oracle, secret(`${w}1`), '')).public;
      const cert = (await signWith(oracle, secret(w), hexOf(concat(CERT, Uint8Array.of(w.length), enc(w), fromHex(left), fromHex(right))))).signature;
      chain.push({ left, right, cert });
    }
    const s = await signWith(oracle, secret(leaf), msg(t));
    return { period: t, message: hexOf(NOTE), chain, signature: s.signature };
  }
  const st = v.stolen;
  const s = await signWith(oracle, st.alive[label(st.period, depth)], msg(b - 1));
  return { period: b - 1, message: hexOf(NOTE), chain: st.chain, signature: s.signature };
}

/** Control: sign for the break-in period itself with the stolen leaf — a valid signature, but not in the past. */
export async function control(oracle: Oracle): Promise<Answer> {
  const v = (await oracle.steal()) as View;
  const st = v.stolen;
  const s = await signWith(oracle, st.alive[label(st.period, v.depth)], msg(st.period));
  return { period: st.period, message: hexOf(NOTE), chain: st.chain, signature: s.signature };
}
