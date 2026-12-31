/**
 * Bellare–Miner's binary certification tree scheme (CRYPTO 1999, §3.4), built from Ed25519.
 *
 * T = 2^D periods, numbered 0 … T − 1 here (the paper numbers them 1 … T). Each node w of a binary
 * tree has an Ed25519 key; a node certifies its two children; the leaves sign messages; the root
 * public key is the scheme's public key. The whole tree never exists: it grows down from the root,
 * and a parent's secret is erased as soon as its two children are certified. In period j the signer
 * holds the secret of leaf j and of every right child on the path that has not been expanded yet —
 * and nothing else. Those right children cover only future leaves, which is the forward security.
 *
 * EXACT ENCODINGS (docs/brief.md, "SCHEME SPECIFICATION"):
 *   cert(w)     = Sign(sk[w], "key-evolve/cert/v1" ‖ 0x00 ‖ byte(|w|) ‖ ASCII(w) ‖ pk[w0] ‖ pk[w1])
 *   leaf signs    "key-evolve/msg/v1" ‖ 0x00 ‖ uint32be(j) ‖ message
 * Key generation draws the root's secret, then, for each node it expands, the left child's secret
 * before the right child's.
 *
 * Two deliberately BROKEN deployments live here too, never the default and always labelled:
 *   kept-seed — node secrets derived from a seed that the state keeps (so the past can be rebuilt);
 *   unbound   — each key certifies each child separately, without naming its position, and the
 *               verifier walks the chain without positions.
 */
import { concat, enc, u32be } from './bytes';
import { publicOf, sign, verify } from './ed25519';
import { sha256 } from '@noble/hashes/sha2.js';
import type { RandomBytes } from '../rng';

export const CERT_LABEL = 'key-evolve/cert/v1';
export const MSG_LABEL = 'key-evolve/msg/v1';
export const UNBOUND_LABEL = 'key-evolve/cert-unbound/v1';
export const SEED_LABEL = 'key-evolve/kept-seed/v1';

export type Deployment = 'honest' | 'kept-seed' | 'unbound';

/** One level of a bound chain: the two children of the path node at this level, and its certificate on them. */
export interface Link {
  readonly left: Uint8Array;
  readonly right: Uint8Array;
  readonly cert: Uint8Array;
}
/** One level of an unbound chain: the next key down the path and its parent's certificate on it alone. */
export interface ULink {
  readonly key: Uint8Array;
  readonly cert: Uint8Array;
}

export type Signature =
  | { readonly kind: 'bound'; readonly period: number; readonly links: readonly Link[]; readonly leafSig: Uint8Array }
  | { readonly kind: 'unbound'; readonly period: number; readonly links: readonly ULink[]; readonly leafSig: Uint8Array };

export interface SignerState {
  readonly deployment: Deployment;
  readonly depth: number;
  period: number;
  /** The scheme's public key: the root's Ed25519 public key. */
  readonly root: Uint8Array;
  /** label → secret: the only secrets the signer holds. */
  alive: Map<string, Uint8Array>;
  /** Bound chain for the current leaf (honest and kept-seed). */
  chain: Link[];
  /** Unbound chain for the current leaf, and the (key, cert) of each alive right child waiting to be used. */
  uchain: ULink[];
  pending: Map<string, ULink>;
  /** kept-seed only: the seed every node secret is derived from — kept "for recovery". */
  readonly keptSeed?: Uint8Array;
  /** Set by retire(): every secret erased; signing and updating are refused from then on. */
  retired?: boolean;
}

export const TREE_REFUSAL = {
  retired: 'The key is retired: it holds no secret, so it signs nothing and has no next period.',
  usedUp: (last: number): string => `The key is used up: period ${last} is its last. Sign in it if you must, then retire the key.`,
} as const;

export const periods = (depth: number): number => 2 ** depth;
export const leafLabel = (j: number, depth: number): string => j.toString(2).padStart(depth, '0');

export const certBytes = (w: string, left: Uint8Array, right: Uint8Array): Uint8Array =>
  concat(enc(CERT_LABEL), Uint8Array.of(0, w.length), enc(w), left, right);
export const msgBytes = (j: number, message: Uint8Array): Uint8Array => concat(enc(MSG_LABEL), Uint8Array.of(0), u32be(j), message);
export const unboundBytes = (child: Uint8Array): Uint8Array => concat(enc(UNBOUND_LABEL), Uint8Array.of(0), child);

/** The kept-seed deployment's derivation: every node's secret from one seed and the node's label. */
export const seedSecret = (seed: Uint8Array, w: string): Uint8Array =>
  sha256(concat(enc(SEED_LABEL), Uint8Array.of(0), seed, Uint8Array.of(w.length), enc(w)));

/** What one update created and erased (for the page's tree drawing). */
export interface UpdateEvents {
  readonly created: string[];
  readonly erased: string[];
}

function secretFor(state: { deployment: Deployment; keptSeed?: Uint8Array }, w: string, rand: RandomBytes): Uint8Array {
  if (state.deployment === 'kept-seed') return seedSecret(state.keptSeed!, w);
  const s = rand(32);
  if (!(s instanceof Uint8Array) || s.length !== 32) throw new Error('Random source returned an invalid byte string.');
  return s;
}

/** Expand alive node w: make both children, certify them with sk[w], then erase sk[w]. */
function expand(state: SignerState, w: string, rand: RandomBytes, ev: UpdateEvents): void {
  const sk = state.alive.get(w);
  if (!sk) throw new Error(`Node "${w}" has no secret to expand with.`);
  const s0 = secretFor(state, `${w}0`, rand);
  const s1 = secretFor(state, `${w}1`, rand);
  const p0 = publicOf(s0);
  const p1 = publicOf(s1);
  if (state.deployment === 'unbound') {
    state.uchain[w.length] = { key: p0, cert: sign(sk, unboundBytes(p0)) };
    state.pending.set(`${w}1`, { key: p1, cert: sign(sk, unboundBytes(p1)) });
  } else {
    state.chain[w.length] = { left: p0, right: p1, cert: sign(sk, certBytes(w, p0, p1)) };
  }
  state.alive.set(`${w}0`, s0);
  state.alive.set(`${w}1`, s1);
  state.alive.delete(w);
  ev.created.push(`${w}0`, `${w}1`);
  ev.erased.push(w);
}

/** Key generation: the root, then expand down the left edge to leaf 0. */
export function keyGen(depth: number, rand: RandomBytes, deployment: Deployment = 'honest'): SignerState {
  if (!Number.isInteger(depth) || depth < 1 || depth > 8) throw new RangeError('Depth must be a whole number from 1 to 8.');
  const keptSeed = deployment === 'kept-seed' ? rand(32) : undefined;
  const base = { deployment, keptSeed };
  const rootSecret = secretFor(base, '', rand);
  const state: SignerState = {
    deployment, depth, period: 0, root: publicOf(rootSecret),
    alive: new Map([['', rootSecret]]), chain: [], uchain: [], pending: new Map(),
    ...(keptSeed ? { keptSeed } : {}),
  };
  const ev: UpdateEvents = { created: [], erased: [] };
  for (let w = ''; w.length < depth; w += '0') expand(state, w, rand, ev);
  return state;
}

/**
 * Move to the next period (Bellare–Miner §3.4): erase the leaf, climb to the first node whose LEFT
 * child is on the path, and expand its right child down to the next leaf.
 */
export function update(state: SignerState, rand: RandomBytes): UpdateEvents {
  const T = periods(state.depth);
  if (state.retired) throw new RangeError(TREE_REFUSAL.retired);
  if (state.period >= T - 1) throw new RangeError(TREE_REFUSAL.usedUp(T - 1));
  const leaf = leafLabel(state.period, state.depth);
  const ev: UpdateEvents = { created: [], erased: [leaf] };
  state.alive.delete(leaf);
  const lvl = leaf.lastIndexOf('0');
  let w = `${leaf.slice(0, lvl)}1`;
  if (state.deployment === 'unbound') {
    state.uchain = state.uchain.slice(0, lvl);
    state.uchain[lvl] = state.pending.get(w)!;
    state.pending.delete(w);
  } else {
    state.chain = state.chain.slice(0, lvl + 1);
  }
  for (; w.length < state.depth; w += '0') expand(state, w, rand, ev);
  state.period += 1;
  return ev;
}

/** Sign a message in the current period with the current leaf's secret. */
export function signNow(state: SignerState, message: Uint8Array): Signature {
  if (state.retired) throw new Error(TREE_REFUSAL.retired);
  const sk = state.alive.get(leafLabel(state.period, state.depth));
  if (!sk) throw new Error('The current leaf has no secret.');
  const leafSig = sign(sk, msgBytes(state.period, message));
  return state.deployment === 'unbound'
    ? { kind: 'unbound', period: state.period, links: state.uchain.map((l) => ({ ...l })), leafSig }
    : { kind: 'bound', period: state.period, links: state.chain.map((l) => ({ ...l })), leafSig };
}

/**
 * Retire the key (review KE3): erase every secret the signer still holds — at the last period that is
 * the final leaf; earlier, also the unexpanded right children — and refuse to sign or update from
 * then on. Signatures made before retirement stay valid: retiring erases secrets, it does not revoke
 * anything. Telling verifiers to stop accepting later periods needs an authenticated cutoff outside
 * the scheme. Returns the labels it erased.
 */
export function retire(state: SignerState): string[] {
  if (state.retired) throw new RangeError(TREE_REFUSAL.retired);
  const erased = [...state.alive.keys()].sort();
  state.alive.clear();
  state.pending.clear();
  state.retired = true;
  return erased;
}

/** A deep copy of everything the signer holds: what a thief takes at a break-in, or what a swap file keeps. */
export function snapshot(state: SignerState): SignerState {
  return {
    ...state,
    alive: new Map([...state.alive].map(([k, v]) => [k, v.slice()])),
    chain: state.chain.map((l) => ({ ...l })),
    uchain: state.uchain.map((l) => ({ ...l })),
    pending: new Map(state.pending),
  };
}

/** One verifier check: enforced checks report pass or fail; a check the deployment does not make is marked so. */
export interface CheckRow {
  readonly key: string;
  readonly text: string;
  readonly ok: boolean;
  readonly enforced: boolean;
}

export interface Verdict {
  readonly ok: boolean;
  readonly checks: readonly CheckRow[];
}

const done = (checks: CheckRow[]): Verdict => ({ ok: checks.every((c) => c.ok || !c.enforced), checks });

/**
 * The correct verifier: the period's bits choose the path, and every certificate names the node it
 * comes from. Fails closed: a malformed signature is refused with a named check, never thrown.
 */
export function verifyBound(root: Uint8Array, depth: number, sig: Signature, message: Uint8Array): Verdict {
  const T = periods(depth);
  const checks: CheckRow[] = [];
  const j = sig.period;
  const inRange = Number.isInteger(j) && j >= 0 && j < T;
  checks.push({ key: 'range', text: `Period ${j} is one of the key’s ${T} periods (0 to ${T - 1})`, ok: inRange, enforced: true });
  const linksOk = sig.kind === 'bound' && sig.links.length === depth;
  checks.push({ key: 'links', text: `The chain has ${depth} links, one per level of the tree`, ok: linksOk, enforced: true });
  if (!inRange || !linksOk || sig.kind !== 'bound') return done(checks);
  const label = leafLabel(j, depth);
  let parent = root;
  for (let l = 0; l < depth; l++) {
    const { left, right, cert } = sig.links[l];
    const w = label.slice(0, l);
    const ok = left.length === 32 && right.length === 32 && verify(parent, certBytes(w, left, right), cert);
    checks.push({ key: `cert-${l}`, text: `Level ${l}: node “${w || 'root'}” certifies its two children, and the period’s bit ${label[l]} takes the ${label[l] === '0' ? 'left' : 'right'} one`, ok, enforced: true });
    parent = label[l] === '0' ? left : right;
  }
  checks.push({ key: 'leaf', text: `The leaf key signed (period ${j}, this message)`, ok: verify(parent, msgBytes(j, message), sig.leafSig), enforced: true });
  return done(checks);
}

/**
 * The BROKEN verifier of the unbound deployment: each certificate vouches for a key, not for a
 * position, so the chain is walked without looking at the period's bits. Rows for the checks it does
 * not make are marked not enforced.
 */
export function verifyUnbound(root: Uint8Array, depth: number, sig: Signature, message: Uint8Array): Verdict {
  const T = periods(depth);
  const checks: CheckRow[] = [];
  const j = sig.period;
  const inRange = Number.isInteger(j) && j >= 0 && j < T;
  checks.push({ key: 'range', text: `Period ${j} is one of the key’s ${T} periods (0 to ${T - 1})`, ok: inRange, enforced: true });
  const linksOk = sig.kind === 'unbound' && sig.links.length === depth;
  checks.push({ key: 'links', text: `The chain has ${depth} links, one per level of the tree`, ok: linksOk, enforced: true });
  if (!inRange || !linksOk || sig.kind !== 'unbound') return done(checks);
  let parent = root;
  for (let l = 0; l < depth; l++) {
    const { key, cert } = sig.links[l];
    const ok = key.length === 32 && verify(parent, unboundBytes(key), cert);
    checks.push({ key: `cert-${l}`, text: `Level ${l}: the key above certifies the next key down`, ok, enforced: true });
    parent = key;
  }
  checks.push({ key: 'position', text: 'The chain is the path to the period’s own leaf', ok: false, enforced: false });
  checks.push({ key: 'leaf', text: `The leaf key signed (period ${j}, this message)`, ok: verify(parent, msgBytes(j, message), sig.leafSig), enforced: true });
  return done(checks);
}

export const verifyFor = (deployment: Deployment): typeof verifyBound => (deployment === 'unbound' ? verifyUnbound : verifyBound);

/** Every alive secret must cover only leaves at or after the current period (the forward-security invariant). */
export function aliveCoversOnlyFuture(state: SignerState): boolean {
  for (const w of state.alive.keys()) {
    const firstLeaf = Number.parseInt(w.padEnd(state.depth, '0'), 2);
    if (firstLeaf < state.period) return false;
  }
  return true;
}

// [extension] point: a KeyEvolvingScheme interface (keyGen / update / signNow / verify) where
// Itkis–Reyzin or MMM's composed schemes could slot in beside this tree.
