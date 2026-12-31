import { enc, hexOf, short } from '../fs/bytes';
import { nodeStatus } from '../fs/scenarios';
import { keyGen, leafLabel, signNow, update, verifyBound, type Signature, type SignerState, type UpdateEvents } from '../fs/tree';
import { DEFAULT_BYTES } from '../rng';
import { checkList } from './checks';
import { h, note, panelIntro, rawData, threatModel, verdict } from './dom';

const D = 3;
const T = 2 ** D;
const STATUS_TEXT = { held: 'secret held', erased: 'secret erased', future: 'not made yet' } as const;
const STATUS_ICON = { held: '◆', erased: '×', future: '·' } as const;
const MESSAGE = 'Minutes of the March meeting';

/** The first and last period whose leaf lies under node w. */
const span = (w: string): [number, number] => [Number.parseInt(w.padEnd(D, '0'), 2), Number.parseInt(w.padEnd(D, '1'), 2)];
const nodeName = (w: string): string => (w === '' ? 'root' : w);

export function renderTreePanel(root: HTMLElement): void {
  let st: SignerState;
  let created: Set<string>;
  let last: UpdateEvents;
  let sig: Signature | null = null;
  const next = h('button', { type: 'button', class: 'btn btn-primary', id: 'tr-next' }, 'Move to the next period');
  const signBtn = h('button', { type: 'button', class: 'btn', id: 'tr-sign' }, 'Sign the minutes now');
  const reset = h('button', { type: 'button', class: 'btn btn-ghost', id: 'tr-reset' }, 'Start over with a new key');
  const status = h('p', { id: 'tr-status', role: 'status', 'aria-live': 'polite' });
  const tree = h('div', { id: 'tr-tree', class: 'key-tree' });
  const sigOut = h('div', { id: 'tr-sig-out', 'aria-live': 'polite' });
  const raw = h('div', { id: 'tr-raw-wrap' });

  function drawTree(): void {
    const leaf = leafLabel(st.period, D);
    const levels: HTMLElement[] = [];
    for (let l = 0; l <= D; l++) {
      const labels = Array.from({ length: 2 ** l }, (_, i) => (l === 0 ? '' : i.toString(2).padStart(l, '0')));
      levels.push(h('ol', { class: `tree-level tree-level-${l}`, role: 'list', 'aria-label': l === D ? `Level ${l}: the leaves, one per period` : `Level ${l}` },
        ...labels.map((w) => {
          const s = nodeStatus(st, created, w);
          const [a, b] = span(w);
          const onPath = leaf.startsWith(w);
          return h('li', { class: `tree-node tree-${s}${onPath ? ' tree-path' : ''}${w === leaf ? ' tree-current' : ''}`, 'data-node': w || 'root', 'data-status': s },
            h('span', { class: 'tree-name' }, nodeName(w)),
            h('span', { class: 'tree-state' }, h('span', { 'aria-hidden': 'true' }, `${STATUS_ICON[s]} `), STATUS_TEXT[s]),
            h('span', { class: 'tree-span' }, l === D ? `period ${a}` : `periods ${a}–${b}`),
          );
        })));
    }
    tree.replaceChildren(...levels);
    const held = [...st.alive.keys()].sort();
    status.replaceChildren(
      `Period ${st.period} of 0–${T - 1}. The signer holds ${held.length} secret${held.length === 1 ? '' : 's'}: `,
      h('span', { 'data-field': 'held' }, held.map((w) => `${nodeName(w)} (${w.length === D ? `period ${span(w)[0]}` : `periods ${span(w).join('–')}`})`).join(', ')),
      `. ${last.erased.length ? `The last step erased ${last.erased.map(nodeName).join(', ')}` : ''}${last.created.length ? ` and created ${last.created.join(', ')}` : ''}.`,
    );
    next.toggleAttribute('disabled', st.period >= T - 1);
    if (st.period >= T - 1) status.append(' This is the last period: the key is used up and must be replaced.');
    raw.replaceChildren(rawData('tr-raw', 'The signer’s state as data (labels only — the secrets stay in memory)', {
      depth: D, period: st.period, root: hexOf(st.root), held, erased: [...created].filter((w) => !st.alive.has(w)).sort(),
      signature: sig ? { period: sig.period, message: MESSAGE, links: sig.kind === 'bound' ? sig.links.map((x) => ({ left: hexOf(x.left), right: hexOf(x.right), cert: hexOf(x.cert) })) : [], leafSig: hexOf(sig.leafSig) } : null,
    }));
  }

  function drawSig(): void {
    if (!sig || sig.kind !== 'bound') {
      sigOut.replaceChildren();
      return;
    }
    const v = verifyBound(st.root, D, sig, enc(MESSAGE));
    const label = leafLabel(sig.period, D);
    sigOut.replaceChildren(
      h('h3', {}, `The signature made in period ${sig.period}`),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'The signature’s certificate chain', tabindex: '0' },
        h('table', { class: 'compare-table', id: 'tr-links' },
          h('caption', { class: 'sr-caption' }, 'One link per level: the node, its two children’s public keys, and its certificate on them'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Level'), h('th', { scope: 'col' }, 'Node'), h('th', { scope: 'col' }, 'Left child key'), h('th', { scope: 'col' }, 'Right child key'), h('th', { scope: 'col' }, 'Certificate'), h('th', { scope: 'col' }, 'Path goes'))),
          h('tbody', {}, ...sig.links.map((x, l) => h('tr', {},
            h('th', { scope: 'row' }, String(l)), h('td', {}, nodeName(label.slice(0, l))),
            h('td', { class: 'mono' }, short(x.left)), h('td', { class: 'mono' }, short(x.right)), h('td', { class: 'mono' }, short(x.cert)),
            h('td', {}, label[l] === '0' ? 'left' : 'right')))),
        ),
      ),
      h('p', {}, `Signed bytes: the label, period ${sig.period} as four bytes, then “${MESSAGE}”. Leaf signature `, h('code', {}, short(sig.leafSig)), `. ${4 + D * 128 + 64} bytes in all.`),
      checkList('tr-checks', v.checks, 'The verifier’s checks'),
      v.ok
        ? verdict('pass', sig.period === st.period ? `VALID for period ${sig.period}.` : `STILL VALID for period ${sig.period}, though the signer is now in period ${st.period} and has erased that leaf: erasing a key does not take back what it signed.`)
        : verdict('fail', 'REFUSED.'),
    );
    sigOut.querySelector('.verdict')?.setAttribute('data-verdict', v.ok ? 'valid' : 'refused');
  }

  function fresh(): void {
    st = keyGen(D, DEFAULT_BYTES);
    // Key generation made the root, then both children of each node down the left edge.
    created = new Set(['', ...Array.from({ length: D }, (_, l) => ['0'.repeat(l) + '0', '0'.repeat(l) + '1']).flat()]);
    last = { created: [...created].filter((w) => w !== ''), erased: Array.from({ length: D }, (_, l) => '0'.repeat(l)) };
    sig = null;
    drawTree();
    drawSig();
  }
  next.addEventListener('click', () => {
    if (st.period >= T - 1) return;
    last = update(st, DEFAULT_BYTES);
    for (const w of last.created) created.add(w);
    drawTree();
    drawSig();
  });
  signBtn.addEventListener('click', () => {
    sig = signNow(st, enc(MESSAGE));
    drawTree();
    drawSig();
  });
  reset.addEventListener('click', fresh);

  root.replaceChildren(
    panelIntro(
      'Inside the key tree',
      `Bellare and Miner’s tree scheme with ${T} periods. Every node of the tree is an ordinary Ed25519 key; each node signs (certifies) the public keys of its two children; the leaves, one per period, sign messages. The public key is the root’s public key alone.`,
      'The trick is when keys are made and erased. A node’s children are made only when needed, and the moment a node has certified them its own secret is erased. So in any period the signer holds the leaf for now plus, at each level, at most one right-hand node that covers only later periods. Step through the periods and watch.',
    ),
    h('div', { class: 'action-row' }, next, signBtn, reset),
    status,
    h('p', { class: 'tree-legend' }, h('span', { 'aria-hidden': 'true' }, '◆ '), 'secret held  ', h('span', { 'aria-hidden': 'true' }, '× '), 'secret erased  ', h('span', { 'aria-hidden': 'true' }, '· '), 'not made yet. The outlined nodes are the path to this period’s leaf.'),
    tree,
    sigOut,
    raw,
    note('info', 'A signature carries one link per level — the two child keys and the parent’s certificate on them — so the verifier can walk from the root to the leaf, choosing left or right by the period’s bits. Size grows with the number of levels, not the number of periods.'),
    note('caveat', 'Erasing here means dropping the secret from the signer’s state. JavaScript cannot promise the bytes are wiped from memory, and nor can most real systems without care — which is exactly where Exhibit 04 starts.'),
    threatModel({
      attacker: 'None yet: this exhibit shows the honest signer.',
      access: '—',
      trusted: 'Ed25519; the randomness for each new node key.',
      success: '—',
      notShown: 'Bellare and Miner’s main scheme, which avoids the tree with a number-theoretic key that squares itself forward each period; and Itkis–Reyzin’s faster successor. Both are described, not built.',
    }),
  );
  fresh();
}
