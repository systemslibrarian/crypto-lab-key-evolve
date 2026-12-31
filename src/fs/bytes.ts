/** Byte helpers shared by the schemes. */

export const enc = (s: string): Uint8Array => new TextEncoder().encode(s);

export const hexOf = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** Strict hex parsing: an even number of hex digits, nothing else. Returns null otherwise. */
export function parseHex(s: unknown): Uint8Array | null {
  if (typeof s !== 'string' || s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) return null;
  return Uint8Array.from(s.match(/../g) ?? [], (p) => Number.parseInt(p, 16));
}

export function fromHex(s: string): Uint8Array {
  const b = parseHex(s);
  if (!b) throw new TypeError(`Not a hex string: ${s.slice(0, 20)}`);
  return b;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export const u32be = (n: number): Uint8Array => Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);

export const equalBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

/** First 8 and last 6 hex digits, for tables. */
export const short = (b: Uint8Array): string => {
  const h = hexOf(b);
  return h.length <= 16 ? h : `${h.slice(0, 8)}…${h.slice(-6)}`;
};
