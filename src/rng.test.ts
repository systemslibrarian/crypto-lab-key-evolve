import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { cryptoBytes, DEFAULT_BYTES } from './rng';

describe('Randomness', () => {
  it('the shipped default byte source is crypto.getRandomValues', () => {
    expect(DEFAULT_BYTES).toBe(cryptoBytes);
    const spy = vi.spyOn(crypto, 'getRandomValues');
    const a = DEFAULT_BYTES(32);
    const b = DEFAULT_BYTES(32);
    expect(a.length).toBe(32);
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
    expect(spy).toHaveBeenCalledTimes(2);
    spy.mockRestore();
  });
  it('no UI module imports the seeded test generator or Math.random', () => {
    const dir = join(__dirname, 'ui');
    for (const f of readdirSync(dir)) expect(readFileSync(join(dir, f), 'utf8')).not.toMatch(/testing\/seeded|Math\.random/);
    expect(readFileSync(join(__dirname, 'main.ts'), 'utf8')).not.toMatch(/testing\/seeded|Math\.random/);
  });
});
