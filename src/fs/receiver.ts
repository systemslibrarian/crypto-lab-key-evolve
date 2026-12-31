/**
 * The forward-secure RECEIVER as a sequential process (review KE1, 31 Dec 2026).
 *
 * It holds exactly one secret: the generator state for its current period, State_i. In period i it
 * opens period i's ciphertext with Out_i = HMAC(State_i, 1) and reports what it read; `update()` then
 * replaces State_i with State_{i+1} = HMAC(State_i, 0) and keeps no reference to the old one. It
 * never holds State_0 after period 0, so nothing in this object can recompute an earlier period's
 * key. Exhibit 03's run is built from this object, not from a copy of State_0.
 *
 * "Erased" in this file means "no longer referenced by the receiver". JavaScript gives no control
 * over physical memory — the engine may have copied the bytes — so this models the erasure
 * assumption the scheme needs; it does not wipe memory.
 *
 * Kept apart on purpose: whoever WRITES a fixture (the unit tests, with a seeded random source, or
 * the claims suite, walking a published state forward with node:crypto) may know State_0 or replay
 * the chain. That instructor's oracle lives in the tests. The receiver never exposes State_0, and
 * the scenario never asks for it.
 */
import { decryptWith, ENC_PERIODS, publicKeys, secretsFrom, type Ciphertext } from './encrypt';
import { next, out } from './fsprg';
import type { RandomBytes } from '../rng';

export const RECEIVER_REFUSAL = {
  notYet: (p: number, now: number): string => `Period ${p} has not begun: the receiver is in period ${now} and opens each period’s mail in that period.`,
  past: (p: number, now: number, tried: number): string =>
    `Period ${p} is before the receiver’s period ${now}. Its key came from a state the receiver no longer holds; none of the ${tried} keys its current state can produce opens it.`,
  usedUp: (last: number): string => `Period ${last} is the last: there is no later state to move to.`,
} as const;

export interface Opened {
  /** The plaintext, or null when nothing the receiver holds opens it. */
  readonly plaintext: Uint8Array | null;
  /** Set when the receiver did not open it, naming why. */
  readonly refusal?: string;
  /** How many keys its current state let it try. */
  readonly keysTried: number;
}

/**
 * What any holder of State_from can do to a ciphertext: compute every key from period `from` on and
 * try them. The receiver uses this for mail from before its period, and the thief uses it for
 * everything it recorded. The right period's key is tried when it is derivable; otherwise every
 * derivable key is tried, so a refusal is a computed failure, not a policy.
 */
export async function openWithState(state: Uint8Array, from: number, pks: readonly Uint8Array[], c: Ciphertext): Promise<Opened> {
  const keys = secretsFrom(state, from, pks.length);
  const own = keys[c.period] ?? null;
  if (own) return { plaintext: await decryptWith(own, pks[c.period], c), keysTried: 1 };
  let tried = 0;
  for (const k of keys) {
    if (!k) continue;
    tried++;
    const pt = await decryptWith(k, pks[c.period], c);
    if (pt) return { plaintext: pt, keysTried: tried };
  }
  return { plaintext: null, keysTried: tried };
}

export class Receiver {
  #state: Uint8Array;
  #period = 0;
  /** The published per-period public keys. A sender must get these authentically: substituted keys break everything. */
  readonly publicKeys: readonly Uint8Array[];

  private constructor(state0: Uint8Array, count: number) {
    this.#state = state0.slice();
    this.publicKeys = publicKeys(state0, count);
  }

  /** Key generation: draw State_0, publish every period's public key, keep State_0 only. */
  static create(rand: RandomBytes, count = ENC_PERIODS): Receiver {
    const s0 = rand(32);
    if (!(s0 instanceof Uint8Array) || s0.length !== 32) throw new Error('Random source returned an invalid byte string.');
    return new Receiver(s0, count);
  }

  get period(): number {
    return this.#period;
  }

  /** Every secret the receiver holds, copied: always exactly one 32-byte state. */
  held(): Uint8Array[] {
    return [this.#state.slice()];
  }

  /** What a break-in copies: the current state (a copy; changing it changes nothing here). */
  expose(): Uint8Array {
    return this.#state.slice();
  }

  /** Open a ciphertext with what the receiver holds now. */
  async open(c: Ciphertext): Promise<Opened> {
    if (c.period > this.#period) return { plaintext: null, refusal: RECEIVER_REFUSAL.notYet(c.period, this.#period), keysTried: 0 };
    if (c.period === this.#period) {
      return { plaintext: await decryptWith(out(this.#state), this.publicKeys[c.period], c), keysTried: 1 };
    }
    const r = await openWithState(this.#state, this.#period, this.publicKeys, c);
    return r.plaintext ? r : { ...r, refusal: RECEIVER_REFUSAL.past(c.period, this.#period, r.keysTried) };
  }

  /** Step to the next period: State_{i+1} replaces State_i, and the receiver keeps no reference to State_i. */
  update(): void {
    if (this.#period >= this.publicKeys.length - 1) throw new RangeError(RECEIVER_REFUSAL.usedUp(this.publicKeys.length - 1));
    this.#state = next(this.#state);
    this.#period += 1;
  }
}
