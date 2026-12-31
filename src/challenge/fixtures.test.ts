/**
 * Shared browser/Python fixtures: games the page played (real Ed25519 keys, the tree grown and erased
 * up to the break-in), with every oracle call the worked program and the control made, their answers
 * and whether they won. The Python kit rebuilds each game from the same bytes with its own Ed25519
 * (the RFC 8032 §6 illustration) and must produce the same view, the same calls, the same answers
 * and the same verdicts.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXERCISES, GAME_BYTES, createKeyGame, type ExerciseId } from './key-game';
import { control, worked } from './strategies';
import { hexOf } from '../fs/bytes';

const FILE = resolve('python/fixtures/cases.json');

type Call = { method: string; argument: unknown; result: unknown };
async function record(id: ExerciseId, strategy: typeof worked, bytes: Uint8Array) {
  const game = await createKeyGame(id, { randomBytes: () => bytes });
  const calls: Call[] = [];
  const oracle = {
    steal: async () => { const r = await game.oracles.steal([]); calls.push({ method: 'steal', argument: [], result: r }); return r; },
    sign: async (a: [string, string]) => { const r = await game.oracles.sign(a); calls.push({ method: 'sign', argument: a, result: r }); return r; },
  };
  const answer = await strategy(oracle);
  return { calls, answer, won: (await game.finish(game.parseResult(answer))).won };
}

describe('shared browser/Python fixtures', () => {
  it('cases.json: real games, every call each program made, its answer and the outcome', async () => {
    if (process.env.WRITE_FIXTURES) {
      const cases = [];
      for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
        for (const s of [1, 2]) {
          const bytes = Uint8Array.from({ length: GAME_BYTES }, (_, i) => (s * 101 + i * 29 + id.length * 7) & 255);
          cases.push({ exercise: id, bytes: hexOf(bytes), worked: await record(id, worked, bytes), control: await record(id, control, bytes) });
        }
      }
      writeFileSync(FILE, `${JSON.stringify({ cases }, null, 1)}\n`);
    }
    const data = JSON.parse(readFileSync(FILE, 'utf8')) as { cases: { exercise: ExerciseId; bytes: string; worked: { calls: Call[]; answer: unknown; won: boolean }; control: { calls: Call[]; won: boolean } }[] };
    expect(data.cases).toHaveLength(8);
    for (const c of data.cases) {
      // Replaying the recorded results through the same program gives the recorded calls and answer.
      let i = 0;
      const replay = {
        steal: async () => c.worked.calls[i++].result,
        sign: async (a: [string, string]) => { expect(a).toEqual(c.worked.calls[i].argument); return c.worked.calls[i++].result; },
      };
      expect(await worked(replay)).toEqual(c.worked.answer);
      // And a fresh game from the same bytes gives the same view and the same verdict.
      const bytes = Uint8Array.from(Buffer.from(c.bytes, 'hex'));
      const game = await createKeyGame(c.exercise, { randomBytes: () => bytes });
      expect(await game.oracles.steal([])).toEqual(c.worked.calls[0].result);
      expect((await game.finish(game.parseResult(c.worked.answer))).won).toBe(c.worked.won);
      expect(c.control.won).toBe(false);
    }
    expect(data.cases.map((c) => c.worked.won)).toEqual([false, false, true, true, true, true, true, true]);
  });
});
