/**
 * Forward-secure public-key encryption, the "trivial" way: one X25519 key per period, all of them
 * published (Bellare–Miner §3.1; Canetti–Halevi–Katz §3.2 name its cost — an N-fold increase in the
 * public key). The receiver's secret side is a single forward-secure generator state (src/fs/fsprg.ts):
 * period i's X25519 secret is Out_i, so holding State_i opens period i and later, and nothing before.
 *
 * Encrypt to period i (exact encoding, docs/brief.md):
 *   e ← 32 random bytes; epk = X25519(e, 9); z = X25519(e, pk_i)
 *   key ‖ nonce = HKDF-SHA-256(ikm = z, salt = epk ‖ pk_i, info = "key-evolve/enc/v1" ‖ uint32be(i), L = 44)
 *   ct = AES-256-GCM(key, nonce, plaintext, aad = uint32be(i))         (WebCrypto)
 *
 * Canetti–Halevi–Katz shrink the public key to logarithmic size with binary tree encryption over a
 * bilinear group; that construction is described on the page, not built.
 */
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concat, enc, u32be } from './bytes';
import { next, out } from './fsprg';
import type { RandomBytes } from '../rng';

export const ENC_LABEL = 'key-evolve/enc/v1';
export const ENC_PERIODS = 8;

export interface Ciphertext {
  readonly period: number;
  readonly epk: Uint8Array;
  readonly ct: Uint8Array;
}

/** The public key: all eight period keys, X25519(Out_i). */
export function publicKeys(state0: Uint8Array, count = ENC_PERIODS): Uint8Array[] {
  const pks: Uint8Array[] = [];
  let s = state0;
  for (let i = 0; i < count; i++) {
    pks.push(x25519.getPublicKey(out(s)));
    s = next(s);
  }
  return pks;
}

const ab = (b: Uint8Array): ArrayBuffer => b.slice().buffer as ArrayBuffer;

function derive(z: Uint8Array, epk: Uint8Array, pk: Uint8Array, period: number): { key: Uint8Array; nonce: Uint8Array } {
  const okm = hkdf(sha256, z, concat(epk, pk), concat(enc(ENC_LABEL), u32be(period)), 44);
  return { key: okm.slice(0, 32), nonce: okm.slice(32) };
}

export async function encryptTo(pks: readonly Uint8Array[], period: number, plaintext: Uint8Array, rand: RandomBytes): Promise<Ciphertext> {
  if (!Number.isInteger(period) || period < 0 || period >= pks.length) throw new RangeError(`Period ${period} has no published key.`);
  const e = rand(32);
  const epk = x25519.getPublicKey(e);
  const z = x25519.getSharedSecret(e, pks[period]);
  const { key, nonce } = derive(z, epk, pks[period], period);
  const k = await crypto.subtle.importKey('raw', ab(key), 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: ab(nonce), additionalData: ab(u32be(period)) }, k, ab(plaintext)));
  return { period, epk, ct };
}

/**
 * Try to open a ciphertext with a period secret (Out_i). Returns the plaintext, or null when the tag
 * does not verify — a wrong period's secret, a tampered ciphertext, or no secret at all.
 */
export async function decryptWith(secret: Uint8Array | null, pk: Uint8Array, c: Ciphertext): Promise<Uint8Array | null> {
  if (!secret) return null;
  try {
    const z = x25519.getSharedSecret(secret, c.epk);
    const { key, nonce } = derive(z, c.epk, pk, c.period);
    const k = await crypto.subtle.importKey('raw', ab(key), 'AES-GCM', false, ['decrypt']);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ab(nonce), additionalData: ab(u32be(c.period)) }, k, ab(c.ct)));
  } catch {
    return null;
  }
}

/** The period secrets a holder of State_from can compute: Out_i for i ≥ from, nothing earlier. */
export function secretsFrom(state: Uint8Array, from: number, count = ENC_PERIODS): (Uint8Array | null)[] {
  const res: (Uint8Array | null)[] = new Array(count).fill(null);
  let s = state;
  for (let i = from; i < count; i++) {
    res[i] = out(s);
    s = next(s);
  }
  return res;
}

// [extension] point: a PeriodKeys interface (publish / secretFor / update) where a Canetti–Halevi–Katz
// binary-tree scheme would replace the linear list of period keys.
