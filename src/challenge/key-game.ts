/**
 * The Challenge: you broke into a signer at period b. Forge a signature for a period BEFORE b.
 *
 * Each game makes a fresh depth-4 key (16 periods) with real Ed25519 keys, runs it to a break-in at
 * a random period b from 8 to 15, and hands you everything the signer holds at that moment.
 * oracle.steal() returns it; oracle.sign(secret, message) is an Ed25519 signing helper (any program
 * could compute the same thing — the Python kit's labkit/ed25519.py does). You win with a signature
 * that the exercise's verifier accepts for a period below b.
 *
 * Exact best success: erased 0 (it would take an Ed25519 forgery), swap-copy 1 (sign at the copy's
 * period), kept-seed 1 (rebuild any past leaf and its certificates), unbound 1 (sign with the stolen
 * leaf and claim an earlier period).
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { sha256 } from '@noble/hashes/sha2.js';
import { concat, enc, hexOf, parseHex, u32be } from '../fs/bytes';
import { publicOf, sign } from '../fs/ed25519';
import {
  keyGen, snapshot, update, verifyFor,
  type Deployment, type Link, type Signature, type SignerState, type ULink,
} from '../fs/tree';
import type { RandomBytes } from '../rng';

export const EXERCISES = {
  erased: { deployment: 'honest', swap: false, label: 'Keys erased on schedule' },
  'swap-copy': { deployment: 'honest', swap: true, label: 'An old copy in swap' },
  'kept-seed': { deployment: 'kept-seed', swap: false, label: 'The seed kept for recovery' },
  unbound: { deployment: 'unbound', swap: false, label: 'Certificates that do not name the position' },
} as const satisfies Record<string, { deployment: Deployment; swap: boolean; label: string }>;
export type ExerciseId = keyof typeof EXERCISES;

export const DEPTH = 4;
export const PERIODS = 16;
export const GAME_BYTES = 34;
export const SIGN_LIMIT = 64;
export const MAX_MESSAGE = 1024;
export const GAME_RNG_LABEL = 'key-evolve game rng';

export const SIGN_MESSAGE = 'sign takes two arguments: a 32-byte secret and a message, each as bytes or a hex string.';
export const SIGN_LIMIT_MESSAGE = `At most ${SIGN_LIMIT} calls of sign in one game.`;
export const STEAL_MESSAGE = 'steal takes no arguments.';
export const RETURN_MESSAGE = 'Return {"period": int, "message": hex, "chain": [...], "signature": hex}, with the chain in the stolen state\'s format.';
export const FIRST_MESSAGE = 'Break in first: call oracle.steal().';
export const CLOSED_MESSAGE = 'This game is already closed.';

/** Break-in period and swap-copy period from the game's last two random bytes. */
export const breakInOf = (bytes: Uint8Array): number => 8 + (bytes[32] & 7);
export const swapPeriodOf = (bytes: Uint8Array): number => bytes[33] % breakInOf(bytes);

/** The game's stand-in for the operating system's random source: draw i = SHA-256(label ‖ seed ‖ uint32be(i)). */
export function gameRandom(seed: Uint8Array): RandomBytes {
  let i = 0;
  let buf: Uint8Array = new Uint8Array(0);
  return (n) => {
    while (buf.length < n) buf = concat(buf, sha256(concat(enc(GAME_RNG_LABEL), seed, u32be(i++))));
    const out = buf.slice(0, n);
    buf = buf.slice(n);
    return out;
  };
}

export function stateJson(st: SignerState): Record<string, unknown> {
  return {
    period: st.period,
    alive: Object.fromEntries([...st.alive].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => [k, hexOf(v)])),
    chain: st.deployment === 'unbound'
      ? st.uchain.map((l) => ({ key: hexOf(l.key), cert: hexOf(l.cert) }))
      : st.chain.map((l) => ({ left: hexOf(l.left), right: hexOf(l.right), cert: hexOf(l.cert) })),
    pending: Object.fromEntries([...st.pending].map(([k, l]) => [k, { key: hexOf(l.key), cert: hexOf(l.cert) }])),
    keptSeed: st.keptSeed ? hexOf(st.keptSeed) : null,
  };
}

export interface KeyAnswer {
  readonly period: number;
  readonly message: Uint8Array;
  readonly sig: Signature;
}

const bytesOf = (v: unknown, length?: number): Uint8Array | null => {
  const b = v instanceof Uint8Array ? v : parseHex(v);
  return b && (length === undefined || b.length === length) ? b : null;
};
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array);
const hasKeys = (v: Record<string, unknown>, keys: string[]): boolean => Object.keys(v).length === keys.length && keys.every((k) => k in v);

/** Parse a student's answer strictly; null if it is not exactly the documented shape. */
export function parseAnswer(raw: unknown, unbound: boolean): KeyAnswer | null {
  if (!isRecord(raw) || !hasKeys(raw, ['period', 'message', 'chain', 'signature'])) return null;
  const { period, chain } = raw;
  const message = bytesOf(raw.message);
  const leafSig = bytesOf(raw.signature, 64);
  if (!(typeof period === 'number' && Number.isInteger(period) && period >= 0 && period < PERIODS)) return null;
  if (!message || message.length > MAX_MESSAGE || !leafSig || !Array.isArray(chain) || chain.length !== DEPTH) return null;
  if (unbound) {
    const links: ULink[] = [];
    for (const l of chain) {
      if (!isRecord(l) || !hasKeys(l, ['key', 'cert'])) return null;
      const key = bytesOf(l.key, 32);
      const cert = bytesOf(l.cert, 64);
      if (!key || !cert) return null;
      links.push({ key, cert });
    }
    return { period, message, sig: { kind: 'unbound', period, links, leafSig } };
  }
  const links: Link[] = [];
  for (const l of chain) {
    if (!isRecord(l) || !hasKeys(l, ['left', 'right', 'cert'])) return null;
    const left = bytesOf(l.left, 32);
    const right = bytesOf(l.right, 32);
    const cert = bytesOf(l.cert, 64);
    if (!left || !right || !cert) return null;
    links.push({ left, right, cert });
  }
  return { period, message, sig: { kind: 'bound', period, links, leafSig } };
}

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

export async function createKeyGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<KeyAnswer>> {
  const ex = EXERCISES[id];
  if (!ex) throw new TypeError('Unknown construction.');
  const bytes = platform.randomBytes(GAME_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const b = breakInOf(bytes);
  const s = swapPeriodOf(bytes);
  const rand = gameRandom(bytes.slice(0, 32));
  const st = keyGen(DEPTH, rand, ex.deployment);
  let copy: SignerState | null = null;
  for (let i = 0; i < b; i++) {
    if (ex.swap && i === s) copy = snapshot(st);
    update(st, rand);
  }
  const view = {
    exercise: id,
    depth: DEPTH,
    periods: PERIODS,
    breakIn: b,
    publicKey: hexOf(st.root),
    verifier: ex.deployment === 'unbound' ? 'unbound' : 'bound',
    stolen: stateJson(st),
    swapCopy: copy ? stateJson(copy) : null,
  };
  const transcript: StudentQuery[] = [];
  let stolen = false;
  let signs = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const parseResult = (raw: unknown): KeyAnswer => {
    checkOpen();
    if (!stolen) return fail(new Error(FIRST_MESSAGE));
    const a = parseAnswer(raw, ex.deployment === 'unbound');
    if (!a) return fail(new TypeError(RETURN_MESSAGE));
    return a;
  };
  return {
    oracles: Object.freeze({
      steal: async (argument: unknown) => {
        checkOpen();
        if (!(argument === undefined || (Array.isArray(argument) && argument.length === 0))) return fail(new TypeError(STEAL_MESSAGE));
        stolen = true;
        transcript.push({ method: 'steal', input: '', output: `break-in at period ${b}` });
        return JSON.parse(JSON.stringify(view)) as WireValue;
      },
      sign: async (argument: unknown) => {
        checkOpen();
        try {
          if (!Array.isArray(argument) || argument.length !== 2) throw new TypeError(SIGN_MESSAGE);
          const secret = bytesOf(argument[0], 32);
          const message = bytesOf(argument[1]);
          if (!secret || !message || message.length > MAX_MESSAGE + 64) throw new TypeError(SIGN_MESSAGE);
          if (signs >= SIGN_LIMIT) throw new RangeError(SIGN_LIMIT_MESSAGE);
          signs++;
          const pub = publicOf(secret);
          const sig = sign(secret, message);
          return { public: hexOf(pub), signature: hexOf(sig) } as WireValue;
        } catch (error) {
          return fail(error);
        }
      },
    }),
    parseResult,
    finish: async (answer: KeyAnswer) => {
      // The workspace hands finish the value parseResult returned; it is checked again here.
      checkOpen();
      if (!stolen) return fail(new Error(FIRST_MESSAGE));
      const a = answer && answer.sig && answer.message instanceof Uint8Array && answer.sig.period === answer.period ? answer : fail(new TypeError(RETURN_MESSAGE));
      closed = true;
      const verdict = verifyFor(ex.deployment)(st.root, DEPTH, a.sig, a.message);
      const past = a.period < b;
      const won = verdict.ok && past;
      transcript.push({ method: 'answer', input: `period ${a.period}`, output: verdict.ok ? 'verifies' : 'refused' });
      return {
        won,
        title: won ? `Forged: a valid signature for period ${a.period}, before the break-in` : verdict.ok ? 'Valid, but not in the past' : 'Refused by the verifier',
        detail: won
          ? `The verifier accepted your signature for period ${a.period}; the break-in was at period ${b}.`
          : verdict.ok
            ? `Your signature for period ${a.period} verifies — but the break-in was at period ${b}, so that period was the thief's anyway.`
            : `The verifier refused your signature for period ${a.period}: ${verdict.checks.filter((c) => c.enforced && !c.ok).map((c) => c.text).join('; ')}.`,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: id, breakIn: b, period: a.period, signs, verifies: verdict.ok },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
