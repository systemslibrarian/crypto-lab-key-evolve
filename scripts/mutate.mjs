#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: 'the update keeps the leaf secret it should erase',
    file: 'src/fs/tree.ts',
    anchor: '  state.alive.delete(leaf);\n',
    replace: '\n',
    owner: UNIT('G: after five updates the signer holds exactly the secrets of 101 and 11'),
  },
  {
    id: 'M02', what: 'expanding a node keeps the parent secret after certifying its children',
    file: 'src/fs/tree.ts',
    anchor: '  state.alive.delete(w);\n  ev.created.push',
    replace: '  ev.created.push',
    owner: UNIT('every signature over 16 periods verifies, also under node:crypto, and the secrets held cover only the future'),
  },
  {
    id: 'M03', what: 'the update climbs to the wrong node (the first left turn, not the last)',
    file: 'src/fs/tree.ts',
    anchor: "  const lvl = leaf.lastIndexOf('0');",
    replace: "  const lvl = leaf.indexOf('0');",
    owner: UNIT('every signature over 16 periods verifies, also under node:crypto, and the secrets held cover only the future'),
  },
  {
    id: 'M04', what: 'the verifier ignores the period’s bit at the root (shown on the page)',
    file: 'src/fs/tree.ts',
    anchor: "    parent = label[l] === '0' ? left : right;",
    replace: "    parent = l === 0 || label[l] === '0' ? left : right;",
    owner: CLAIM('the timeline: every signature re-verified with node:crypto'),
  },
  {
    id: 'M05', what: 'certificates omit the node’s name',
    file: 'src/fs/tree.ts',
    anchor: 'concat(enc(CERT_LABEL), Uint8Array.of(0, w.length), enc(w), left, right)',
    replace: 'concat(enc(CERT_LABEL), Uint8Array.of(0, w.length), left, right)',
    owner: UNIT('G: after five updates the signer holds exactly the secrets of 101 and 11'),
  },
  {
    id: 'M06', what: 'the leaf signs the message without its period',
    file: 'src/fs/tree.ts',
    anchor: 'concat(enc(MSG_LABEL), Uint8Array.of(0), u32be(j), message)',
    replace: 'concat(enc(MSG_LABEL), Uint8Array.of(0), u32be(j * 0), message)',
    owner: UNIT('H: the period-5 signature on "hello"'),
  },
  {
    id: 'M07', what: 'the thief only uses the stolen leaf, never the stolen right children',
    file: 'src/fs/thief.ts',
    anchor: '    const w = [...st.alive.keys()].find((k) => label.startsWith(k));',
    replace: '    const w = [...st.alive.keys()].find((k) => label === k);',
    owner: UNIT('honest tree, break-in at 6 of 16'),
  },
  {
    id: 'M08', what: 'the generator steps its state with the output branch',
    file: 'src/fs/fsprg.ts',
    anchor: 'export const next = (state: Uint8Array): Uint8Array => hmac(sha256, state, Uint8Array.of(0));',
    replace: 'export const next = (state: Uint8Array): Uint8Array => hmac(sha256, state, Uint8Array.of(1));',
    owner: UNIT('I: FsGen with HMAC-SHA-256'),
  },
  {
    id: 'M09', what: 'decryption drops the period from the AAD (shown on the page)',
    file: 'src/fs/encrypt.ts',
    anchor: "additionalData: ab(u32be(c.period)) }, k, ab(c.ct)",
    replace: "additionalData: ab(u32be(0)) }, k, ab(c.ct)",
    owner: CLAIM('forward-secure decryption: node:crypto walks the stolen state forward'),
  },
  {
    id: 'M10', what: 'the swap copy never reaches the thief (shown on the page)',
    file: 'src/fs/scenarios.ts',
    anchor: '  const stolen = swap ? [snapshot(st), swap] : [snapshot(st)];',
    replace: '  const stolen = swap && FAILURE_BREAK_IN < 0 ? [snapshot(st), swap] : [snapshot(st)];',
    owner: CLAIM('when erasure fails: each deployment re-verified with node:crypto'),
  },
  {
    id: 'M11', what: 'the thief rebuilds the leaf from the kept seed under the wrong name',
    file: 'src/fs/thief.ts',
    anchor: 'leafSig: sign(seedSecret(st.keptSeed!, label), msgBytes(t, message))',
    replace: "leafSig: sign(seedSecret(st.keptSeed!, `${label}0`), msgBytes(t, message))",
    owner: UNIT('the kept seed rebuilds the owner'),
  },
  {
    id: 'M12', what: 'the unbound deployment certifies the left child with the bound encoding',
    file: 'src/fs/tree.ts',
    anchor: '    state.uchain[w.length] = { key: p0, cert: sign(sk, unboundBytes(p0)) };',
    replace: '    state.uchain[w.length] = { key: p0, cert: sign(sk, certBytes(w, p0, p1)) };',
    owner: UNIT('unbound certificates: the relabelled signature passes'),
  },
  {
    id: 'M13', what: 'the negative-claim text removed from the fixture',
    file: 'src/ui/futurePanel.ts',
    anchor: "  'Forward security on this page protects only the periods before the break-in. A thief holding",
    replace: "  'Forward security on this page protects every period. A thief holding",
    owner: CLAIM('the negative claim: the thief'),
  },
  {
    id: 'M14', what: 'a certificate check inside the fixture switched off',
    file: 'src/fs/tree.ts',
    anchor: "takes the ${label[l] === '0' ? 'left' : 'right'} one`, ok, enforced: true });",
    replace: "takes the ${label[l] === '0' ? 'left' : 'right'} one`, ok, enforced: false });",
    owner: CLAIM('the negative claim: the thief'),
  },
  {
    id: 'M15', what: 'the static key’s thief signs a different period than it claims (shown on the page)',
    file: 'src/fs/scenarios.ts',
    anchor: '    const staticSig = sign(key.secret, msgBytes(t, m));',
    replace: '    const staticSig = sign(key.secret, msgBytes(t + 1, m));',
    owner: CLAIM('the timeline: every signature re-verified with node:crypto'),
  },
  {
    id: 'M16', what: 'the tree exhibit shows the state one update stale (shown on the page)',
    file: 'src/ui/treePanel.ts',
    anchor: "    const held = [...st.alive.keys()].sort();",
    replace: "    const held = [...st.alive.keys(), ...last.erased.slice(0, 1)].sort();",
    owner: CLAIM('the key tree: the held secrets follow'),
  },
  // ── Review fixes, 31 Dec 2026 (docs/review-2026-12-31.md) ──────────────────
  {
    id: 'M17', what: 'KE1: the receiver never steps its state forward (it keeps State 0 for ever)',
    file: 'src/fs/receiver.ts',
    anchor: '    this.#state = next(this.#state);',
    replace: '    this.#state = this.#period < 0 ? next(this.#state) : this.#state.slice();',
    owner: CLAIM('forward-secure decryption: node:crypto walks the stolen state forward'),
  },
  {
    id: 'M18', what: 'KE1: the receiver opens mail from a later period before that period begins',
    file: 'src/fs/receiver.ts',
    anchor: '    if (c.period > this.#period) return { plaintext: null, refusal: RECEIVER_REFUSAL.notYet(c.period, this.#period), keysTried: 0 };\n',
    replace: '',
    owner: UNIT('FAIL-CLOSED: the receiver refuses mail from a later period'),
  },
  {
    id: 'M19', what: 'KE3: a retired key still tries to sign (no retirement check)',
    file: 'src/fs/tree.ts',
    anchor: '  if (state.retired) throw new Error(TREE_REFUSAL.retired);\n',
    replace: '',
    owner: CLAIM('the key tree FAIL-CLOSED: the last period still signs'),
  },
  {
    id: 'M20', what: 'KE3: retiring keeps the secrets it should erase',
    file: 'src/fs/tree.ts',
    anchor: '  state.alive.clear();\n',
    replace: '',
    owner: CLAIM('the key tree FAIL-CLOSED: the last period still signs'),
  },
  {
    id: 'M21', what: 'KE3: a retired key still moves to its next period',
    file: 'src/fs/tree.ts',
    anchor: '  if (state.retired) throw new RangeError(TREE_REFUSAL.retired);\n  if (state.period >= T - 1)',
    replace: '  if (state.period >= T - 1)',
    owner: UNIT('FAIL-CLOSED: a retired key refuses to sign, to update'),
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
