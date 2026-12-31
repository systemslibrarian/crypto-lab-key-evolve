import { TIMELINE_DEPTH, timeline, type Timeline } from '../fs/scenarios';
import { DEFAULT_BYTES } from '../rng';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, toneChip, verdict } from './dom';

const T = 2 ** TIMELINE_DEPTH;
const MOVE: Record<string, string> = {
  derive: 'grew a path down from a stolen secret',
  relabel: 'nothing stolen covers it: re-used the stolen leaf and claimed this period',
  seed: 'rebuilt it from the kept seed',
};

export function renderTimelinePanel(root: HTMLElement): void {
  const pick = select('tl-break', Array.from({ length: T - 1 }, (_, i) => [String(i + 1), `Period ${i + 1}`]), '6');
  const out = h('div', { id: 'tl-out', 'aria-live': 'polite' });

  function draw(r: Timeline): void {
    const staticForged = r.cells.filter((c) => c.staticAccepted).length;
    const treeForged = r.cells.filter((c) => c.treeAccepted);
    const pastForged = treeForged.filter((c) => c.period < r.breakIn).length;
    const futureAll = r.cells.filter((c) => c.period >= r.breakIn).every((c) => c.treeAccepted);
    out.replaceChildren(
      h('p', { id: 'tl-stolen' }, `At the break-in in period ${r.breakIn} the thief copies everything each signer holds. The static signer holds its one secret key. The tree signer holds ${r.stolenLabels.length} secrets — nodes `,
        h('code', { 'data-field': 'stolen-labels' }, r.stolenLabels.join(', ')),
        ' — the current leaf and the unexpanded right children on its path, which cover only later periods.'),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'The thief’s attempt for every period', tabindex: '0' },
        h('table', { class: 'compare-table', id: 'tl-grid' },
          h('caption', { class: 'sr-caption' }, `For each period, whether the thief’s signature is accepted, with the break-in at period ${r.breakIn}`),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Period'), h('th', { scope: 'col' }, 'Static Ed25519 key'), h('th', { scope: 'col' }, 'Forward-secure tree'), h('th', { scope: 'col' }, 'How the thief made the tree signature'))),
          h('tbody', {}, ...r.cells.map((c) => h('tr', { 'data-period': String(c.period), class: c.period === r.breakIn ? 'row-mine' : undefined },
            h('th', { scope: 'row' }, String(c.period), h('span', { class: 'row-note' }, c.period < r.breakIn ? 'before the break-in' : c.period === r.breakIn ? 'the break-in' : 'after')),
            h('td', { 'data-static': String(c.staticAccepted) }, c.staticAccepted ? toneChip('alarm', 'forged — accepted', 'forged') : toneChip('optimal', 'refused', 'refused')),
            h('td', { 'data-tree': String(c.treeAccepted) }, c.treeAccepted ? toneChip('alarm', 'forged — accepted', 'forged') : toneChip('optimal', 'refused', 'refused')),
            h('td', { class: 'row-move' }, MOVE[c.treeMove]),
          ))),
        ),
      ),
      pastForged === 0 && futureAll
        ? verdict('alarm', `Static key: forged in all ${staticForged} periods. Tree: forged in ${treeForged.length} — periods ${r.breakIn} to ${T - 1} — and refused in every one of the ${r.breakIn} periods before the break-in.`)
        : verdict('fail', `Unexpected: the tree was forged in ${pastForged} period(s) before the break-in.`),
      rawData('tl-raw', 'Every attempt as data (public keys, signatures)', r),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', pastForged === 0 && futureAll ? 'past-safe-future-lost' : 'past-forged');
  }

  const run = (): void => draw(timeline(Number(pick.value), DEFAULT_BYTES));
  pick.addEventListener('change', run);
  root.replaceChildren(
    panelIntro(
      'The break-in timeline',
      'A signature key usually lasts for years. If a thief copies it in year five, the usual answer is that every signature it ever made becomes suspect — the thief can now sign anything and date it to year one. Forward security splits time into periods and changes the secret key at the end of each one, erasing the old key. A thief who breaks in at some period can still sign from then on, but not for any period before.',
      `Here are two signers with ${T} periods each: one with an ordinary Ed25519 key that never changes, and one with Bellare and Miner’s tree of Ed25519 keys (next exhibit). Choose when the thief breaks in. For every period the thief tries to sign a backdated note with what it stole, and the real verifier answers.`,
    ),
    h('div', { class: 'controls' }, control('tl-break', 'The thief breaks in during', selectWrap(pick), 'Every row is recomputed with fresh keys when you change this.')),
    out,
    note('caveat', 'Both signers verify the same way at every period. The only difference is what was still in memory when the thief arrived — the static key has nothing to erase.'),
    threatModel({
      attacker: 'A thief who copies the signer’s whole memory once, during the chosen period, and can then compute anything.',
      access: 'Every secret the signer holds at that moment, and every public value.',
      trusted: 'Ed25519 and SHA-512, and that erased secrets are really gone.',
      success: 'A signature the real verifier accepts for some period.',
      notShown: 'What a verifier should do about the thief’s future signatures — that is revocation (Exhibit 05).',
    }),
  );
  run();
}
