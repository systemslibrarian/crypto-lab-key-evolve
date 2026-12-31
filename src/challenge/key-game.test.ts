import { describe, expect, it } from 'vitest';
import {
  CLOSED_MESSAGE, DEPTH, EXERCISES, FIRST_MESSAGE, GAME_BYTES, RETURN_MESSAGE, SIGN_LIMIT, SIGN_LIMIT_MESSAGE, SIGN_MESSAGE, STEAL_MESSAGE,
  breakInOf, createKeyGame, swapPeriodOf, type ExerciseId,
} from './key-game';
import { control, worked } from './strategies';
import { aliveCoversOnlyFuture } from '../fs/tree';

const fixed = (seed: number) => ({ randomBytes: (n: number) => Uint8Array.from({ length: n }, (_, i) => (seed * 37 + i * 11) & 255) });
async function play(id: ExerciseId, strategy: typeof worked, seed: number) {
  const game = await createKeyGame(id, fixed(seed));
  const raw = await strategy(game.oracles as never);
  return game.finish(game.parseResult(raw));
}
const view = async (id: ExerciseId, seed: number) => (await (await createKeyGame(id, fixed(seed))).oracles.steal([])) as Record<string, any>;

describe('The key-evolve Challenge', () => {
  it('the worked program wins exactly as predicted: erased 0, swap-copy 1, kept-seed 1, unbound 1', async () => {
    const expected: Record<ExerciseId, boolean> = { erased: false, 'swap-copy': true, 'kept-seed': true, unbound: true };
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) for (const seed of [1, 2, 3]) expect((await play(id, worked, seed)).won, `${id} ${seed}`).toBe(expected[id]);
  });

  it('the erased exercise refuses the relabelled signature at the certificate on the level where the paths part', async () => {
    const r = await play('erased', worked, 4);
    expect(r.won).toBe(false);
    expect(r.title).toBe('Refused by the verifier');
  });

  it('the control signs for the break-in period itself: valid, never a win', async () => {
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
      const r = await play(id, control, 5);
      expect(r.won, id).toBe(false);
      expect(r.title, id).toBe('Valid, but not in the past');
    }
  });

  it('the view: break-in 8…15, the stolen state covers only the future, a swap copy only in swap-copy, a seed only in kept-seed', async () => {
    for (const seed of [1, 2, 3, 4, 5, 6, 7, 8]) {
      const bytes = fixed(seed).randomBytes(GAME_BYTES);
      const b = breakInOf(bytes);
      expect(b).toBeGreaterThanOrEqual(8);
      expect(b).toBeLessThanOrEqual(15);
      expect(swapPeriodOf(bytes)).toBeLessThan(b);
      for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
        const v = await view(id, seed);
        expect(v.breakIn).toBe(b);
        expect(v.stolen.period).toBe(b);
        expect(v.depth).toBe(DEPTH);
        for (const w of Object.keys(v.stolen.alive)) expect(Number.parseInt(w.padEnd(DEPTH, '0'), 2), `${id} ${w}`).toBeGreaterThanOrEqual(b);
        expect(v.swapCopy === null).toBe(id !== 'swap-copy');
        if (v.swapCopy) expect(v.swapCopy.period).toBe(swapPeriodOf(bytes));
        expect(v.stolen.keptSeed === null).toBe(id !== 'kept-seed');
        expect(v.verifier).toBe(id === 'unbound' ? 'unbound' : 'bound');
      }
    }
    expect(aliveCoversOnlyFuture).toBeTypeOf('function');
  });

  it('fails closed: steal with arguments, bad sign arguments, the sign limit, an answer first, malformed answers, sticky failure, a closed game', async () => {
    const g = await createKeyGame('erased', fixed(1));
    await expect(g.oracles.steal([1])).rejects.toThrow(STEAL_MESSAGE);
    await expect(g.oracles.steal([])).rejects.toThrow(STEAL_MESSAGE);
    for (const bad of [undefined, [], ['00'], ['zz', ''], ['00'.repeat(31), ''], ['00'.repeat(32), 'x'], ['00'.repeat(32), '00', '00'], 'x']) {
      const h = await createKeyGame('erased', fixed(1));
      await expect(h.oracles.sign(bad)).rejects.toThrow(SIGN_MESSAGE);
    }
    const lim = await createKeyGame('erased', fixed(1));
    for (let i = 0; i < SIGN_LIMIT; i++) await lim.oracles.sign(['11'.repeat(32), '']);
    await expect(lim.oracles.sign(['11'.repeat(32), ''])).rejects.toThrow(SIGN_LIMIT_MESSAGE);
    const early = await createKeyGame('erased', fixed(1));
    expect(() => early.parseResult({})).toThrow(FIRST_MESSAGE);
    const good = await worked((await createKeyGame('unbound', fixed(1))).oracles as never);
    const bads: unknown[] = [
      null, 5, {}, { ...good, extra: 1 }, { ...good, period: 16 }, { ...good, period: -1 }, { ...good, period: 1.5 }, { ...good, message: 'xyz' },
      { ...good, signature: '00' }, { ...good, chain: good.chain.slice(1) }, { ...good, chain: [...good.chain.slice(1), { key: 'zz', cert: '00' }] },
      { ...good, message: '00'.repeat(1025) },
    ];
    for (const bad of bads) {
      const h = await createKeyGame('unbound', fixed(1));
      await h.oracles.steal([]);
      expect(() => h.parseResult(bad)).toThrow(RETURN_MESSAGE);
      expect(() => h.parseResult(good)).toThrow(RETURN_MESSAGE); // sticky
    }
    // A bound chain is refused in the unbound exercise, and an unbound chain in a bound one.
    const bound = await worked((await createKeyGame('erased', fixed(1))).oracles as never);
    const u = await createKeyGame('unbound', fixed(1));
    await u.oracles.steal([]);
    expect(() => u.parseResult(bound)).toThrow(RETURN_MESSAGE);
    const e = await createKeyGame('erased', fixed(1));
    await e.oracles.steal([]);
    expect(() => e.parseResult(good)).toThrow(RETURN_MESSAGE);
    const done = await createKeyGame('unbound', fixed(1));
    const ans = await worked(done.oracles as never);
    await done.finish(done.parseResult(ans));
    await expect(done.oracles.steal([])).rejects.toThrow(CLOSED_MESSAGE);
    expect(() => done.parseResult(ans)).toThrow(CLOSED_MESSAGE);
    const parsed = (await (async () => { const d2 = await createKeyGame('unbound', fixed(1)); return { d2, a: d2.parseResult(await worked(d2.oracles as never)) }; })());
    await parsed.d2.finish(parsed.a);
    await expect(parsed.d2.finish(parsed.a)).rejects.toThrow(CLOSED_MESSAGE);
  });

  it('accepts bytes as well as hex, and a JS strategy calling steal() with no argument', async () => {
    const g = await createKeyGame('unbound', fixed(2));
    const v = (await g.oracles.steal(undefined)) as Record<string, any>;
    const s = (await g.oracles.sign([Uint8Array.from(Buffer.from(Object.values(v.stolen.alive)[0] as string, 'hex')), new Uint8Array(3)])) as Record<string, string>;
    expect(s.signature).toMatch(/^[0-9a-f]{128}$/);
    expect(s.public).toMatch(/^[0-9a-f]{64}$/);
  });

  it('draws exactly 34 random bytes per game and refuses a bad random source', async () => {
    let calls = 0;
    await createKeyGame('erased', { randomBytes: (n) => { calls++; expect(n).toBe(GAME_BYTES); return new Uint8Array(n); } });
    expect(calls).toBe(1);
    await expect(createKeyGame('erased', { randomBytes: () => new Uint8Array(3) })).rejects.toThrow('invalid byte string');
    expect(breakInOf(Uint8Array.from({ length: 34 }, (_, i) => (i === 32 ? 0xff : 0)))).toBe(15);
    expect(breakInOf(new Uint8Array(34))).toBe(8);
  });
});
