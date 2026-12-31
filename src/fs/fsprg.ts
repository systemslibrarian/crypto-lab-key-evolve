/**
 * A forward-secure generator, as Buchmann, Dahmen and Hülsing use to make XMSS forward secure
 * (PQCrypto 2011, §4.2): FsGen(State) = (f_State(0) ‖ f_State(1)) = (next State ‖ Out), with the
 * pseudorandom function f instantiated here as HMAC-SHA-256 keyed by the state. Bellare and Yee
 * (CT-RSA 2003, Construction 2.2) give the general form: one call of a standard generator yields an
 * output block and the next state, and the old state is dropped.
 *
 *   Out_i       = HMAC-SHA-256(State_i, 0x01)
 *   State_{i+1} = HMAC-SHA-256(State_i, 0x00)
 *
 * Whoever holds State_i can compute Out_i, Out_{i+1}, … . Why not Out_{i−1}: if HMAC-SHA-256 keyed by
 * the state is a pseudorandom function, (State_{i+1}, Out_i) is indistinguishable from random to
 * anyone without State_i, so later states say nothing usable about earlier outputs — Bellare and
 * Yee's forward-secure generator argument. That needs the PRF assumption AND the deletion of old
 * states; it is more than "HMAC cannot be inverted". It protects the past only: the generator is
 * deterministic, so a copied state yields every later output, and nothing in it heals. (Bellare and
 * Yee show RC4's state update is easily reversible, which is why it is not forward secure.)
 */
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';

export const out = (state: Uint8Array): Uint8Array => hmac(sha256, state, Uint8Array.of(1));
export const next = (state: Uint8Array): Uint8Array => hmac(sha256, state, Uint8Array.of(0));

/** State_i from State_j for i ≥ j: i − j forward steps. Refuses to go backward. */
export function stateAt(from: Uint8Array, fromPeriod: number, period: number): Uint8Array {
  if (period < fromPeriod) throw new RangeError(`State ${fromPeriod} cannot be stepped back to period ${period}.`);
  let s = from;
  for (let i = fromPeriod; i < period; i++) s = next(s);
  return s;
}
