/**
 * Ed25519 (RFC 8032), computed by @noble/curves. The lab uses it as a black box — the subject is
 * which secrets exist when, not the curve (see crypto-lab-ed25519-forge for that). Verification is
 * strict RFC 8032 (zip215 off). src/fs/ed25519.test.ts pins the RFC 8032 §7.1 vectors, including
 * the 1023-byte message, and checks the lab's signatures again with node:crypto.
 */
import { ed25519 } from '@noble/curves/ed25519.js';

export const SIG_BYTES = 64;

/** The public key for a 32-byte secret (RFC 8032's "secret key", a seed). */
export function publicOf(secret: Uint8Array): Uint8Array {
  if (!(secret instanceof Uint8Array) || secret.length !== 32) throw new TypeError('An Ed25519 secret key is 32 bytes.');
  return ed25519.getPublicKey(secret);
}

export function sign(secret: Uint8Array, message: Uint8Array): Uint8Array {
  if (!(secret instanceof Uint8Array) || secret.length !== 32) throw new TypeError('An Ed25519 secret key is 32 bytes.');
  return ed25519.sign(message, secret);
}

/** Strict RFC 8032 verification; any malformed input is simply "not valid". */
export function verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (signature.length !== SIG_BYTES || publicKey.length !== 32) return false;
  try {
    return ed25519.verify(signature, message, publicKey, { zip215: false });
  } catch {
    return false;
  }
}
