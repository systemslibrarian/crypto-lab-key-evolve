/**
 * The thief: what can be signed with what was stolen. Nothing here reads a flag about which periods
 * "should" be forgeable — it runs code on the stolen bytes and hands the result to a verifier.
 *
 *   derive   — find a stolen secret whose subtree contains period t's leaf, and grow a path down to
 *              that leaf with keys of the thief's own (certified by the stolen secret). This is
 *              exactly what the owner would do, so it works for t at or after the break-in.
 *   seed     — the kept-seed deployment: rebuild any node's secret from the seed, and with it the
 *              owner's own certificates (Ed25519 signing is deterministic).
 *   relabel  — when nothing stolen covers period t: sign (t, message) with the stolen leaf key and
 *              present the stolen chain as if it led to t. The correct verifier follows t's bits and
 *              refuses; a verifier that ignores positions accepts.
 */
import { publicOf, sign } from './ed25519';
import {
  certBytes, leafLabel, msgBytes, periods, seedSecret, unboundBytes,
  type Link, type Signature, type SignerState, type ULink,
} from './tree';
import type { RandomBytes } from '../rng';

export type ThiefMove = 'derive' | 'seed' | 'relabel';
export interface ThiefAttempt {
  readonly sig: Signature;
  readonly move: ThiefMove;
  /** The label of the stolen secret the attempt started from. */
  readonly from: string;
  /** Which stolen state it used (0 = taken at the break-in; 1 = an older copy). */
  readonly source: number;
}

/** Rebuild the owner's own path and certificates for period t from the kept seed. */
function fromSeed(st: SignerState, t: number, message: Uint8Array): Signature {
  const label = leafLabel(t, st.depth);
  const links: Link[] = [];
  for (let l = 0; l < st.depth; l++) {
    const w = label.slice(0, l);
    const left = publicOf(seedSecret(st.keptSeed!, `${w}0`));
    const right = publicOf(seedSecret(st.keptSeed!, `${w}1`));
    links.push({ left, right, cert: sign(seedSecret(st.keptSeed!, w), certBytes(w, left, right)) });
  }
  return { kind: 'bound', period: t, links, leafSig: sign(seedSecret(st.keptSeed!, label), msgBytes(t, message)) };
}

/** Grow a path from stolen alive node w down to period t's leaf, with fresh keys of the thief's own. */
function fromAlive(st: SignerState, w: string, t: number, message: Uint8Array, rand: RandomBytes): Signature {
  const label = leafLabel(t, st.depth);
  let sk = st.alive.get(w)!;
  if (st.deployment === 'unbound') {
    // The stolen chain down to w: the current path above w's level, then w's own pending link
    // (or, if w is the stolen leaf itself, the whole stolen chain).
    const lvl = w.length - 1;
    const links: ULink[] = st.uchain.slice(0, lvl);
    links.push(st.pending.get(w) ?? st.uchain[lvl]);
    for (let u = w; u.length < st.depth; u += label[u.length]) {
      const next = rand(32);
      const pk = publicOf(next);
      links.push({ key: pk, cert: sign(sk, unboundBytes(pk)) });
      sk = next;
    }
    return { kind: 'unbound', period: t, links, leafSig: sign(sk, msgBytes(t, message)) };
  }
  const links: Link[] = st.chain.slice(0, w.length);
  for (let u = w; u.length < st.depth; u += label[u.length]) {
    const s0 = rand(32);
    const s1 = rand(32);
    const left = publicOf(s0);
    const right = publicOf(s1);
    links.push({ left, right, cert: sign(sk, certBytes(u, left, right)) });
    sk = label[u.length] === '0' ? s0 : s1;
  }
  return { kind: 'bound', period: t, links, leafSig: sign(sk, msgBytes(t, message)) };
}

/** The thief's best attempt at a signature for period t from the stolen state(s). */
export function thiefSign(stolen: readonly SignerState[], t: number, message: Uint8Array, rand: RandomBytes): ThiefAttempt {
  if (stolen.length === 0) throw new Error('Nothing was stolen.');
  const T = periods(stolen[0].depth);
  if (!Number.isInteger(t) || t < 0 || t >= T) throw new RangeError(`Period ${t} is outside 0 to ${T - 1}.`);
  for (let i = 0; i < stolen.length; i++) {
    const st = stolen[i];
    if (st.keptSeed) return { sig: fromSeed(st, t, message), move: 'seed', from: 'seed', source: i };
    const label = leafLabel(t, st.depth);
    const w = [...st.alive.keys()].find((k) => label.startsWith(k));
    if (w !== undefined) return { sig: fromAlive(st, w, t, message, rand), move: 'derive', from: w, source: i };
  }
  // Nothing stolen covers period t: relabel the stolen leaf's signature.
  const st = stolen[0];
  const leafSk = st.alive.get(leafLabel(st.period, st.depth))!;
  const leafSig = sign(leafSk, msgBytes(t, message));
  const sig: Signature = st.deployment === 'unbound'
    ? { kind: 'unbound', period: t, links: st.uchain.map((l) => ({ ...l })), leafSig }
    : { kind: 'bound', period: t, links: st.chain.map((l) => ({ ...l })), leafSig };
  return { sig, move: 'relabel', from: leafLabel(st.period, st.depth), source: 0 };
}

/** A static Ed25519 key that never changes: the baseline the timeline compares against. */
export interface StaticKey {
  readonly secret: Uint8Array;
  readonly publicKey: Uint8Array;
}
export const staticKey = (rand: RandomBytes): StaticKey => {
  const secret = rand(32);
  return { secret, publicKey: publicOf(secret) };
};
