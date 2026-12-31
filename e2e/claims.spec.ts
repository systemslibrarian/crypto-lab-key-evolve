import { createDecipheriv, createHmac, createPrivateKey, createPublicKey, diffieHellman, hkdfSync, verify as nodeVerify } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * Every exhibit publishes its evidence as JSON. This file rebuilds the lab's encodings from the
 * brief's specification, verifies every certificate and leaf signature with node:crypto's Ed25519,
 * walks the generator's states with node:crypto's HMAC, and redoes every decryption with
 * node:crypto's X25519, HKDF and AES-256-GCM.
 */
const ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const X_SPKI = Buffer.from('302a300506032b656e032100', 'hex');
const X_PKCS8 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const hex = (s: string): Buffer => Buffer.from(s, 'hex');
const edOk = (pub: string, msg: Buffer, sig: string): boolean => {
  try {
    return nodeVerify(null, msg, createPublicKey({ key: Buffer.concat([ED_SPKI, hex(pub)]), format: 'der', type: 'spki' }), hex(sig));
  } catch {
    return false;
  }
};
const u32 = (n: number): Buffer => Buffer.from([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const certBytes = (w: string, l: string, r: string): Buffer => Buffer.concat([Buffer.from('key-evolve/cert/v1'), Buffer.from([0, w.length]), Buffer.from(w), hex(l), hex(r)]);
const msgBytes = (t: number, m: string): Buffer => Buffer.concat([Buffer.from('key-evolve/msg/v1'), Buffer.from([0]), u32(t), Buffer.from(m)]);
const unboundBytes = (k: string): Buffer => Buffer.concat([Buffer.from('key-evolve/cert-unbound/v1'), Buffer.from([0]), hex(k)]);
const label = (t: number, d: number): string => t.toString(2).padStart(d, '0');

type BoundSig = { kind: 'bound'; period: number; links: { left: string; right: string; cert: string }[]; leafSig: string };
type UnboundSig = { kind: 'unbound'; period: number; links: { key: string; cert: string }[]; leafSig: string };
/** The correct verifier, written from the brief: every check, and the first one that fails. */
function verifyBound(root: string, depth: number, sig: BoundSig, message: string): { ok: boolean; firstFail: string | null } {
  const lab = label(sig.period, depth);
  let parent = root;
  for (let l = 0; l < depth; l++) {
    const { left, right, cert } = sig.links[l];
    if (!edOk(parent, certBytes(lab.slice(0, l), left, right), cert)) return { ok: false, firstFail: `cert-${l}` };
    parent = lab[l] === '0' ? left : right;
  }
  return edOk(parent, msgBytes(sig.period, message), sig.leafSig) ? { ok: true, firstFail: null } : { ok: false, firstFail: 'leaf' };
}
function verifyUnbound(root: string, sig: UnboundSig, message: string): boolean {
  let parent = root;
  for (const { key, cert } of sig.links) {
    if (!edOk(parent, unboundBytes(key), cert)) return false;
    parent = key;
  }
  return edOk(parent, msgBytes(sig.period, message), sig.leafSig);
}
/** Bellare–Miner §3.4, as a formula: in period j the signer holds leaf j and, at each level where j's path goes left, the right sibling. */
const heldAt = (j: number, d: number): string[] => {
  const lab = label(j, d);
  return [lab, ...[...lab].flatMap((b, l) => (b === '0' ? [`${lab.slice(0, l)}1`] : []))].sort();
};

async function raw<T>(page: Page, id: string): Promise<T> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null') as T;
}
async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}

test.describe('displayed claims', () => {
  test('the timeline: every signature re-verified with node:crypto — the static key forged everywhere, the tree exactly from the break-in on', async ({ page }) => {
    await boot(page, 'dark');
    type Data = { breakIn: number; periods: number; staticPublicKey: string; treeRoot: string; stolenLabels: string[]; cells: { period: number; staticAccepted: boolean; treeAccepted: boolean; treeMove: string; staticSig: string; treeSig: BoundSig }[] };
    const check = async (b: number): Promise<Data> => {
      await expect.poll(async () => (await raw<Data>(page, 'tl-raw')).breakIn).toBe(b);
      const d = await raw<Data>(page, 'tl-raw');
      expect(d.periods).toBe(16);
      expect(d.stolenLabels).toEqual(heldAt(b, 4));
      for (const c of d.cells) {
        const note = `Transfer the deed to the bearer. (signed for period ${c.period})`;
        expect(edOk(d.staticPublicKey, msgBytes(c.period, note), c.staticSig), `static ${c.period}`).toBe(true);
        expect(c.staticAccepted).toBe(true);
        const v = verifyBound(d.treeRoot, 4, c.treeSig, note);
        expect(v.ok, `tree ${c.period}`).toBe(c.period >= b);
        expect(c.treeAccepted).toBe(v.ok);
        if (c.period < b) {
          // The page names the cause: the first check where the stolen path parts from the claimed one.
          const lb = label(b, 4);
          const lt = label(c.period, 4);
          const split = [...lt].findIndex((x, i) => x !== lb[i]);
          expect(v.firstFail).toBe(split === 3 ? 'leaf' : `cert-${split + 1}`);
        }
        await expect(page.locator(`#tl-grid tr[data-period="${c.period}"] td[data-tree]`)).toHaveAttribute('data-tree', String(v.ok));
      }
      await expect(page.locator('#tl-out .verdict')).toContainText(`forged in ${16 - b} — periods ${b} to 15 — and refused in every one of the ${b} periods before the break-in`);
      return d;
    };
    const first = await check(6);
    await page.locator('#tl-break').selectOption('13');
    const second = await check(13);
    expect(second.treeRoot).not.toBe(first.treeRoot);
  });

  test('the key tree: the held secrets follow Bellare–Miner’s rule at every period, and an old signature stays valid but cannot be relabelled', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Inside the key tree/);
    type Data = { depth: number; period: number; root: string; held: string[]; erased: string[]; signature: BoundSig & { message: string } | null };
    await page.locator('#tr-sign').click();
    for (let j = 0; j < 8; j++) {
      const d = await raw<Data>(page, 'tr-raw');
      expect(d.period).toBe(j);
      expect(d.held).toEqual(heldAt(j, 3));
      // Every erased leaf is a past period; every leaf before this period is erased.
      expect(d.erased.filter((x) => x.length === 3).map((w) => Number.parseInt(w, 2)).sort((a, b) => a - b)).toEqual([...Array(j).keys()]);
      expect(d.signature!.period).toBe(0);
      expect(verifyBound(d.root, 3, { ...d.signature!, kind: 'bound' }, d.signature!.message).ok).toBe(true);
      expect(verifyBound(d.root, 3, { ...d.signature!, kind: 'bound', period: 1 }, d.signature!.message).ok).toBe(false);
      if (j < 7) await page.locator('#tr-next').click();
    }
    await expect(page.locator('#tr-next')).toBeDisabled();
    await expect(page.locator('#tr-status')).toContainText('cannot move on');
    await expect(page.locator('#tr-sig-out .verdict')).toContainText('STILL VALID for period 0');
    await expect(page.locator('#tr-tree [data-status="held"]')).toHaveCount(1);
  });

  test('the key tree FAIL-CLOSED: the last period still signs; retiring erases the last leaf, refuses every later signature, and leaves earlier signatures valid', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Inside the key tree/);
    type Data = { period: number; retired: boolean; root: string; held: string[]; erased: string[]; signature: BoundSig & { message: string } | null };
    for (let j = 0; j < 7; j++) await page.locator('#tr-next').click();
    await page.locator('#tr-sign').click();
    const last = await raw<Data>(page, 'tr-raw');
    expect([last.period, last.retired, last.held]).toEqual([7, false, ['111']]);
    expect(last.signature!.period).toBe(7);
    // Re-verified outside the page: every certificate on the path 1-1-1, then the leaf, with node:crypto.
    const sig = last.signature!;
    let parent = last.root;
    for (let l = 0; l < 3; l++) {
      expect(edOk(parent, certBytes('111'.slice(0, l), sig.links[l].left, sig.links[l].right), sig.links[l].cert), `level ${l}`).toBe(true);
      parent = sig.links[l].right;
    }
    expect(edOk(parent, msgBytes(7, sig.message), sig.leafSig)).toBe(true);
    await expect(page.locator('#tr-sig-out .verdict[data-verdict="valid"]')).toContainText('VALID for period 7');
    await page.locator('#tr-retire').click();
    const after = await raw<Data>(page, 'tr-raw');
    expect([after.retired, after.held]).toEqual([true, []]);
    expect(after.erased).toContain('111');
    await expect(page.locator('#tr-status')).toHaveAttribute('data-retired', 'true');
    await expect(page.locator('#tr-tree [data-status="held"]')).toHaveCount(0);
    await expect(page.locator('#tr-retire')).toBeDisabled();
    await page.locator('#tr-sign').click();
    await expect(page.locator('#tr-sign-msg .verdict[data-verdict="retired-refused"]')).toContainText('retired');
    // The period-7 signature is untouched and still verifies: retiring is not revoking.
    expect((await raw<Data>(page, 'tr-raw')).signature!.leafSig).toBe(sig.leafSig);
    await expect(page.locator('#tr-sig-out .verdict[data-verdict="valid"]')).toBeVisible();
  });

  test('forward-secure decryption: node:crypto walks the stolen state forward, rebuilds the published keys and opens exactly the later notes', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Forward-secure decryption/);
    await page.locator('#dc-break').selectOption('5');
    await page.locator('#dc-run').click();
    await expect(page.locator('#dc-out .verdict[data-verdict="past-sealed-future-read"]')).toBeVisible();
    type Data = { breakIn: number; publicKeys: string[]; stolenState: string; heldPerPeriod: number[]; rows: { period: number; note: string; ciphertext: { epk: string; ct: string }; receiverThen: string | null; thief: string | null; sentByBreakIn: boolean; receiverAtBreakIn: string | null; receiverAtBreakInRefusal: string | null }[] };
    const d = await raw<Data>(page, 'dc-raw');
    expect(d.breakIn).toBe(5);
    let state = hex(d.stolenState);
    for (let i = 5; i < 8; i++) {
      const out = createHmac('sha256', state).update(Buffer.from([1])).digest();
      state = createHmac('sha256', state).update(Buffer.from([0])).digest();
      const priv = createPrivateKey({ key: Buffer.concat([X_PKCS8, out]), format: 'der', type: 'pkcs8' });
      const pub = createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(X_SPKI.length).toString('hex');
      expect(pub, `pk ${i}`).toBe(d.publicKeys[i]);
      const row = d.rows[i];
      const z = diffieHellman({ privateKey: priv, publicKey: createPublicKey({ key: Buffer.concat([X_SPKI, hex(row.ciphertext.epk)]), format: 'der', type: 'spki' }) });
      const okm = Buffer.from(hkdfSync('sha256', z, Buffer.concat([hex(row.ciphertext.epk), hex(pub)]), Buffer.concat([Buffer.from('key-evolve/enc/v1'), u32(i)]), 44));
      const ct = hex(row.ciphertext.ct);
      const dec = createDecipheriv('aes-256-gcm', okm.subarray(0, 32), okm.subarray(32));
      dec.setAAD(u32(i));
      dec.setAuthTag(ct.subarray(ct.length - 16));
      const pt = Buffer.concat([dec.update(ct.subarray(0, ct.length - 16)), dec.final()]).toString();
      expect(pt).toBe(row.note);
      expect(row.thief).toBe(pt);
    }
    // The sequential receiver: one state held in every period; at the break-in it had been sent
    // notes 0 to 5 and could open only note 5 — the same as the thief, for those notes.
    expect(d.heldPerPeriod).toEqual(Array(8).fill(1));
    for (const row of d.rows) {
      expect(row.receiverThen).toBe(row.note);
      expect(row.thief === null).toBe(row.period < 5);
      expect(row.sentByBreakIn).toBe(row.period <= 5);
      expect(row.receiverAtBreakIn).toBe(row.period === 5 ? row.note : null);
      if (row.period < 5) expect(row.receiverAtBreakInRefusal).toContain(`none of the 3 keys`);
    }
    await expect(page.locator('#dc-out [data-field="no-healing"]')).toContainText('Nor does anything heal');
    // Retirement: a changed period retires the result and says so; re-selecting the same period does not.
    await page.locator('#dc-break').selectOption('5');
    await expect(page.locator('#dc-out .verdict')).toBeVisible();
    await page.locator('#dc-break').selectOption('2');
    await expect(page.locator('#dc-out .verdict')).toHaveCount(0);
    await expect(page.locator('#dc-out .evidence-retired')).toContainText('was for a break-in at period 5');
  });

  test('when erasure fails: each deployment re-verified with node:crypto; the correct one refuses, the broken ones accept, and the page names why', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /When erasure fails/);
    type Data = { failure: string; breakIn: number; target: number; root: string; stolen: { period: number; labels: string[]; keptSeed: boolean }[]; move: string; sig: BoundSig | UnboundSig; message: string; accepted: boolean; boundAccepted: boolean };
    const expected: Record<string, { accepted: boolean; move: string }> = {
      erased: { accepted: false, move: 'relabel' }, 'swap-copy': { accepted: true, move: 'derive' }, 'kept-seed': { accepted: true, move: 'seed' }, unbound: { accepted: true, move: 'relabel' },
    };
    for (const kind of ['erased', 'swap-copy', 'kept-seed', 'unbound']) {
      await page.locator('#fl-kind').selectOption(kind);
      await page.locator('#fl-target').selectOption('4');
      await page.locator('#fl-run').click();
      await expect.poll(async () => (await raw<Data>(page, 'fl-raw')).failure).toBe(kind);
      const d = await raw<Data>(page, 'fl-raw');
      expect(d.breakIn).toBe(10);
      expect(d.target).toBe(4);
      expect(d.move).toBe(expected[kind].move);
      expect(d.accepted).toBe(expected[kind].accepted);
      expect(d.stolen[0].labels).toEqual(heldAt(10, 4));
      const independent = d.sig.kind === 'unbound' ? verifyUnbound(d.root, d.sig, d.message) : verifyBound(d.root, 4, d.sig, d.message).ok;
      expect(independent, kind).toBe(expected[kind].accepted);
      if (kind === 'swap-copy') expect(d.stolen[1]).toEqual({ period: 3, labels: heldAt(3, 4), keptSeed: false });
      if (kind === 'swap-copy' || kind === 'kept-seed') {
        expect(d.boundAccepted).toBe(true);
        await expect(page.locator('#fl-bound')).toContainText('No verifier can catch a failure of erasure');
      }
      if (kind === 'unbound') {
        expect(d.boundAccepted).toBe(false);
        await expect(page.locator('#fl-checks [data-check="position"][data-enforced="false"]')).toHaveCount(1);
      }
      if (kind === 'erased') {
        await expect(page.locator('#fl-checks [data-check="cert-1"][data-ok="false"]')).toHaveCount(1); // 0100 parts from 1010 at level 0
      }
      await expect(page.locator('#fl-out .verdict')).toHaveAttribute('data-verdict', d.accepted ? 'backdated-accepted' : 'refused');
      await expect(page.locator('#fl-out .broken-badge')).toHaveCount(kind === 'erased' ? 0 : 1);
    }
    // Retirement and the no-op guard.
    await page.locator('#fl-target').selectOption('4');
    await expect(page.locator('#fl-out .verdict')).toBeVisible();
    await page.locator('#fl-kind').selectOption('kept-seed');
    await expect(page.locator('#fl-out .verdict')).toHaveCount(0);
    await expect(page.locator('#fl-out .evidence-retired')).toContainText('was for “Broken: certificates that do not name the position”');
  });

  test('the negative claim: the thief’s period-11 signature passes every check, re-verified outside the page, and the past stays refused', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Past safe, future lost/);
    await page.locator('#fu-run').click();
    const out = page.locator('#fu-out');
    // 1. Reached.
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-forged"]')).toBeVisible();
    // 2. Every check is enforced and green.
    const keys = await out.locator('#fu-checks [data-check]').evaluateAll((n) => n.map((e) => `${(e as HTMLElement).dataset.check}:${(e as HTMLElement).dataset.ok}`));
    expect(keys).toEqual(['range:true', 'links:true', 'cert-0:true', 'cert-1:true', 'cert-2:true', 'cert-3:true', 'leaf:true']);
    await expect(out.locator('[data-enforced="false"]')).toHaveCount(0);
    type Data = { breakIn: number; root: string; future: { period: number; message: string; sig: BoundSig; accepted: boolean }; past: { period: number; message: string; sig: BoundSig; accepted: boolean } };
    const d = await raw<Data>(page, 'fu-raw');
    expect(d.breakIn).toBe(6);
    expect(verifyBound(d.root, 4, d.future.sig, d.future.message).ok).toBe(true);
    expect(d.future.period).toBe(11);
    expect(verifyBound(d.root, 4, d.past.sig, d.past.message).ok).toBe(false);
    await expect(out.locator('.verdict[data-verdict="past-refused"]')).toBeVisible();
    // 3. The limitation is stated, visibly, in that state.
    const claim = out.locator('.negative-claim[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('Forward security on this page protects only the periods before the break-in.');
    await expect(claim).toContainText('those signatures pass every check the verifier makes');
  });
});
