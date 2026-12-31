/**
 * The computations behind each exhibit, as plain functions returning plain data. The panels render
 * them; the unit tests and the browser claims tests check them. Every verdict here comes from
 * running a verifier or a decryption, never from a flag.
 */
import { enc, hexOf, short } from './bytes';
import { sign, verify } from './ed25519';
import {
  keyGen, leafLabel, msgBytes, periods, snapshot, update, verifyBound, verifyFor,
  type CheckRow, type Deployment, type Signature, type SignerState,
} from './tree';
import { staticKey, thiefSign, type ThiefMove } from './thief';
import { ENC_PERIODS, encryptTo, type Ciphertext } from './encrypt';
import { openWithState, Receiver } from './receiver';
import type { RandomBytes } from '../rng';

export const TIMELINE_DEPTH = 4;
export const thiefNote = (t: number): string => `Transfer the deed to the bearer. (signed for period ${t})`;

/** A signature as JSON: every byte string in hex. */
export function sigJson(sig: Signature): Record<string, unknown> {
  return sig.kind === 'bound'
    ? { kind: 'bound', period: sig.period, links: sig.links.map((l) => ({ left: hexOf(l.left), right: hexOf(l.right), cert: hexOf(l.cert) })), leafSig: hexOf(sig.leafSig) }
    : { kind: 'unbound', period: sig.period, links: sig.links.map((l) => ({ key: hexOf(l.key), cert: hexOf(l.cert) })), leafSig: hexOf(sig.leafSig) };
}

/** Exhibit 01: the thief's attempt at every period, for a static key and for the tree. */
export interface TimelineCell {
  readonly period: number;
  readonly staticAccepted: boolean;
  readonly treeAccepted: boolean;
  readonly treeMove: ThiefMove;
  readonly staticSig: string;
  readonly treeSig: Record<string, unknown>;
}
export interface Timeline {
  readonly breakIn: number;
  readonly periods: number;
  readonly staticPublicKey: string;
  readonly treeRoot: string;
  readonly stolenLabels: string[];
  readonly cells: TimelineCell[];
}

export function timeline(breakIn: number, rand: RandomBytes): Timeline {
  const T = periods(TIMELINE_DEPTH);
  if (!Number.isInteger(breakIn) || breakIn < 0 || breakIn >= T) throw new RangeError(`Break-in must be a period from 0 to ${T - 1}.`);
  const st = keyGen(TIMELINE_DEPTH, rand);
  for (let i = 0; i < breakIn; i++) update(st, rand);
  const stolen = snapshot(st);
  const key = staticKey(rand);
  const cells: TimelineCell[] = [];
  for (let t = 0; t < T; t++) {
    const m = enc(thiefNote(t));
    const staticSig = sign(key.secret, msgBytes(t, m)); // the thief holds the one static key
    const a = thiefSign([stolen], t, m, rand);
    cells.push({
      period: t,
      staticAccepted: verify(key.publicKey, msgBytes(t, m), staticSig),
      treeAccepted: verifyBound(st.root, TIMELINE_DEPTH, a.sig, m).ok,
      treeMove: a.move,
      staticSig: hexOf(staticSig),
      treeSig: sigJson(a.sig),
    });
  }
  return { breakIn, periods: T, staticPublicKey: hexOf(key.publicKey), treeRoot: hexOf(st.root), stolenLabels: [...stolen.alive.keys()].sort(), cells };
}

/** Exhibit 02: one node of the drawn tree. */
export type NodeStatus = 'held' | 'erased' | 'future';
export function nodeStatus(st: SignerState, created: ReadonlySet<string>, w: string): NodeStatus {
  if (st.alive.has(w)) return 'held';
  return created.has(w) ? 'erased' : 'future';
}

/** Exhibit 04: the broken deployments. */
export type Failure = 'erased' | 'swap-copy' | 'kept-seed' | 'unbound';
export const FAILURE_DEPLOYMENT: Readonly<Record<Failure, Deployment>> = { erased: 'honest', 'swap-copy': 'honest', 'kept-seed': 'kept-seed', unbound: 'unbound' };
export const FAILURE_BREAK_IN = 10;
export const SWAP_PERIOD = 3;

export interface FailureRun {
  readonly failure: Failure;
  readonly breakIn: number;
  readonly target: number;
  readonly root: string;
  readonly stolen: { period: number; labels: string[]; keptSeed: boolean }[];
  readonly move: ThiefMove;
  readonly from: string;
  readonly source: number;
  readonly sig: Record<string, unknown>;
  readonly message: string;
  /** The deployment's own verifier. */
  readonly checks: readonly CheckRow[];
  readonly accepted: boolean;
  /** The correct (bound) verifier on the same signature: for kept seed and swap copy the forgery is genuinely valid. */
  readonly boundAccepted: boolean;
}

export function failureRun(failure: Failure, target: number, rand: RandomBytes): FailureRun {
  if (!Number.isInteger(target) || target < 0 || target >= FAILURE_BREAK_IN) throw new RangeError(`Pick a period before the break-in (0 to ${FAILURE_BREAK_IN - 1}).`);
  const deployment = FAILURE_DEPLOYMENT[failure];
  const st = keyGen(TIMELINE_DEPTH, rand, deployment);
  let swap: SignerState | null = null;
  for (let i = 0; i < FAILURE_BREAK_IN; i++) {
    if (i === SWAP_PERIOD && failure === 'swap-copy') swap = snapshot(st);
    update(st, rand);
  }
  const stolen = swap ? [snapshot(st), swap] : [snapshot(st)];
  const m = enc(thiefNote(target));
  const a = thiefSign(stolen, target, m, rand);
  const v = verifyFor(deployment)(st.root, TIMELINE_DEPTH, a.sig, m);
  return {
    failure, breakIn: FAILURE_BREAK_IN, target, root: hexOf(st.root),
    stolen: stolen.map((s) => ({ period: s.period, labels: [...s.alive.keys()].sort(), keptSeed: Boolean(s.keptSeed) })),
    move: a.move, from: a.from, source: a.source, sig: sigJson(a.sig), message: thiefNote(target),
    checks: v.checks, accepted: v.ok, boundAccepted: verifyBound(st.root, TIMELINE_DEPTH, a.sig, m).ok,
  };
}

/** Exhibit 05: the §4.1d fixture — break in at 6, sign for 11 (and try 5). */
export const FUTURE_BREAK_IN = 6;
export const FUTURE_TARGET = 11;
export const PAST_TARGET = 5;
export interface FutureRun {
  readonly breakIn: number;
  readonly root: string;
  readonly future: { period: number; message: string; sig: Record<string, unknown>; checks: readonly CheckRow[]; accepted: boolean; ownerSigned: boolean };
  readonly past: { period: number; message: string; sig: Record<string, unknown>; accepted: boolean };
}
export function futureRun(rand: RandomBytes): FutureRun {
  const st = keyGen(TIMELINE_DEPTH, rand);
  for (let i = 0; i < FUTURE_BREAK_IN; i++) update(st, rand);
  const stolen = [snapshot(st)];
  const mf = enc(thiefNote(FUTURE_TARGET));
  const f = thiefSign(stolen, FUTURE_TARGET, mf, rand);
  const vf = verifyBound(st.root, TIMELINE_DEPTH, f.sig, mf);
  const mp = enc(thiefNote(PAST_TARGET));
  const p = thiefSign(stolen, PAST_TARGET, mp, rand);
  return {
    breakIn: FUTURE_BREAK_IN, root: hexOf(st.root),
    future: { period: FUTURE_TARGET, message: thiefNote(FUTURE_TARGET), sig: sigJson(f.sig), checks: vf.checks, accepted: vf.ok, ownerSigned: false },
    past: { period: PAST_TARGET, message: thiefNote(PAST_TARGET), sig: sigJson(p.sig), accepted: verifyBound(st.root, TIMELINE_DEPTH, p.sig, mp).ok },
  };
}

/** Exhibit 03: forward-secure decryption. */
export interface DecryptRow {
  readonly period: number;
  readonly note: string;
  readonly ciphertext: { epk: string; ct: string };
  /** What the receiver read during the period itself, holding only that period's state. */
  readonly receiverThen: string | null;
  /** Opened by the thief with the state copied at the break-in. */
  readonly thief: string | null;
  /** Whether this note had been sent by the break-in (periods 0 … breakIn). */
  readonly sentByBreakIn: boolean;
  /**
   * At the break-in, the receiver tried every note recorded so far with the one state it then held.
   * null for a note not yet sent, or one it could not open.
   */
  readonly receiverAtBreakIn: string | null;
  /** Its named reason, when it could not open a note that had been sent. */
  readonly receiverAtBreakInRefusal: string | null;
}
export interface DecryptRun {
  readonly breakIn: number;
  readonly publicKeys: string[];
  /** The state the thief copied: the only state the receiver held at the break-in. */
  readonly stolenState: string;
  /** How many secrets the receiver held at each period (always 1: one 32-byte state). */
  readonly heldPerPeriod: number[];
  readonly rows: DecryptRow[];
}
export const ENC_NOTES = ['Rent paid', 'Meet at noon', 'The code is 4417', 'Draft one', 'Board minutes', 'New address', 'Payroll file', 'Final draft'];

/**
 * Run the receiver period by period. In period i a sender encrypts note i to pk_i, the thief records
 * the ciphertext, and the receiver opens it with the state it holds in period i, then steps forward.
 * At the break-in the thief copies that state, and the receiver tries every note sent so far with it.
 * Nothing here holds State_0 or rebuilds an earlier state: the receiver object is the only holder.
 */
export async function decryptRun(breakIn: number, rand: RandomBytes): Promise<DecryptRun> {
  if (!Number.isInteger(breakIn) || breakIn < 0 || breakIn >= ENC_PERIODS) throw new RangeError(`Break-in must be a period from 0 to ${ENC_PERIODS - 1}.`);
  const receiver = Receiver.create(rand);
  const pks = receiver.publicKeys;
  const dec = (b: Uint8Array | null): string | null => (b ? new TextDecoder().decode(b) : null);
  const recorded: Ciphertext[] = [];
  const then: (string | null)[] = [];
  const held: number[] = [];
  const atBreakIn: { read: string | null; refusal: string | null }[] = [];
  let stolen: Uint8Array | null = null;
  for (let i = 0; i < ENC_PERIODS; i++) {
    const c = await encryptTo(pks, i, enc(ENC_NOTES[i]), rand);
    recorded.push(c);
    then.push(dec((await receiver.open(c)).plaintext));
    held.push(receiver.held().length);
    if (i === breakIn) {
      stolen = receiver.expose();
      for (const r of recorded) {
        const o = await receiver.open(r);
        atBreakIn.push({ read: dec(o.plaintext), refusal: o.refusal ?? null });
      }
    }
    if (i < ENC_PERIODS - 1) receiver.update();
  }
  // The thief, later, with the copied state and every recorded ciphertext.
  const thief: (string | null)[] = [];
  for (const c of recorded) thief.push(dec((await openWithState(stolen!, breakIn, pks, c)).plaintext));
  const rows: DecryptRow[] = recorded.map((c, i) => ({
    period: i, note: ENC_NOTES[i], ciphertext: { epk: hexOf(c.epk), ct: hexOf(c.ct) },
    receiverThen: then[i], thief: thief[i], sentByBreakIn: i <= breakIn,
    receiverAtBreakIn: atBreakIn[i]?.read ?? null, receiverAtBreakInRefusal: atBreakIn[i]?.refusal ?? null,
  }));
  return { breakIn, publicKeys: pks.map(hexOf), stolenState: hexOf(stolen!), heldPerPeriod: held, rows };
}

export const shortHex = short;
export { leafLabel };
