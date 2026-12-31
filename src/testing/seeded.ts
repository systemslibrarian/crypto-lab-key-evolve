import { sha256 } from '@noble/hashes/sha2.js';

/**
 * Deterministic bytes for TESTS ONLY (never imported by the UI): draw i of 32 bytes is
 * SHA-256(label ‖ uint32be(i)). With label "key-evolve test rng" this is the test source the brief's
 * acceptance values F–H were computed with, by an independent Python script.
 */
export function seededBytes(label = 'key-evolve test rng'): (n: number) => Uint8Array {
  const prefix = new TextEncoder().encode(label);
  let i = 0;
  let buf = new Uint8Array(0);
  return (n) => {
    while (buf.length < n) {
      const block = sha256(Uint8Array.from([...prefix, (i >>> 24) & 255, (i >>> 16) & 255, (i >>> 8) & 255, i & 255]));
      i++;
      buf = Uint8Array.from([...buf, ...block]);
    }
    const out = buf.slice(0, n);
    buf = buf.slice(n);
    return out;
  };
}
