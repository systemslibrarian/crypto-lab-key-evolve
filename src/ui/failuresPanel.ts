import { FAILURE_BREAK_IN, SWAP_PERIOD, failureRun, type Failure, type FailureRun } from '../fs/scenarios';
import { DEFAULT_BYTES } from '../rng';
import { checkList } from './checks';
import { brokenBadge, control, evidenceRetired, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

const KINDS: [Failure, string][] = [
  ['erased', 'Correct: every key erased on schedule'],
  ['swap-copy', `Broken: a copy of the period-${SWAP_PERIOD} state survived in swap`],
  ['kept-seed', 'Broken: the seed is kept so the tree can be rebuilt'],
  ['unbound', 'Broken: certificates that do not name the position'],
];
const STORY: Record<Failure, string> = {
  erased: 'The honest tree. The thief has only what the signer held at the break-in.',
  'swap-copy': `The honest tree, but the operating system once wrote the signer’s memory to its swap file in period ${SWAP_PERIOD}, and the thief copies that file too. Nothing in the scheme was wrong; the erasure was.`,
  'kept-seed': 'Every node’s key is computed from one seed and the node’s name, and the signer keeps the seed so the tree can be rebuilt after a crash. RFC 8391 describes this kind of key generation for XMSS (one stored seed S, every key recomputed as PRF(S, i)); the 2011 XMSS paper keeps an evolving state instead, to stay forward secure.',
  unbound: 'Each key certifies each child key on its own, without saying left or right, and the verifier just checks that each key in the chain was certified by the one above. The period appears only in the message the leaf signs.',
};
const MOVE: Record<string, string> = {
  derive: 'grew a path from a stolen secret that covers the period',
  seed: 'recomputed the owner’s own keys and certificates for the period from the seed',
  relabel: 'signed with the stolen leaf and claimed the earlier period',
};

export function renderFailuresPanel(root: HTMLElement): void {
  const kind = select('fl-kind', KINDS, 'swap-copy');
  const target = select('fl-target', Array.from({ length: FAILURE_BREAK_IN }, (_, i) => [String(i), `Period ${i}`]), '5');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'fl-run' }, 'Break in and backdate a signature');
  const out = h('div', { id: 'fl-out', 'aria-live': 'polite' });
  let shown: { kind: string; target: string } | null = null;

  function draw(r: FailureRun): void {
    const broken = r.failure !== 'erased';
    out.replaceChildren(
      broken ? brokenBadge('Deliberately broken deployment — for comparison, never a default.') : '',
      h('p', {}, STORY[r.failure]),
      h('dl', { class: 'msg-fields', id: 'fl-facts' },
        h('dt', {}, 'Break-in'), h('dd', {}, `period ${r.breakIn}`),
        h('dt', {}, 'What the thief took'), h('dd', { 'data-field': 'stolen' }, r.stolen.map((s, i) => `${i === 0 ? 'memory at the break-in' : `swap file from period ${s.period}`}: secrets of ${s.labels.join(', ')}${s.keptSeed ? ', and the seed' : ''}`).join('; ')),
        h('dt', {}, 'Target'), h('dd', {}, `a note dated period ${r.target}, before the break-in`),
        h('dt', {}, 'The thief'), h('dd', { 'data-field': 'move' }, MOVE[r.move]),
      ),
      checkList('fl-checks', r.checks, 'This deployment’s verifier'),
      r.accepted
        ? verdict('alarm', `ACCEPTED — a forgery dated period ${r.target}, before the break-in in period ${r.breakIn}.`)
        : verdict('pass', `REFUSED — nothing the thief took covers period ${r.target}.`),
      h('p', { id: 'fl-bound' }, r.boundAccepted
        ? 'The correct verifier accepts this signature too: it is a genuine signature from the owner’s key. No verifier can catch a failure of erasure.'
        : r.failure === 'unbound'
          ? 'The correct verifier — certificates that name the node and its two children, and a path chosen by the period’s bits — refuses this exact signature: the stolen chain leads to the wrong leaf.'
          : 'The correct verifier refuses it as well.'),
      rawData('fl-raw', 'The attempt as data', r),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', r.accepted ? 'backdated-accepted' : 'refused');
  }
  const go = (): void => {
    shown = { kind: kind.value, target: target.value };
    draw(failureRun(kind.value as Failure, Number(target.value), DEFAULT_BYTES));
  };
  const retire = (): void => {
    if (!shown || (shown.kind === kind.value && shown.target === target.value)) return; // nothing changed: keep the result
    const was = KINDS.find(([k]) => k === shown!.kind)![1];
    shown = null;
    out.replaceChildren(evidenceRetired(`The result that was here was for “${was}”. You changed a choice, so it was retired. Press “Break in and backdate a signature” to run it again.`));
  };
  kind.addEventListener('change', retire);
  target.addEventListener('change', retire);
  run.addEventListener('click', go);

  root.replaceChildren(
    panelIntro(
      'When erasure fails',
      'Forward security is a promise about what is no longer stored. Every one of these deployments verifies the owner’s signatures perfectly, every day. They differ in what a thief can find at the break-in.',
      `The break-in is in period ${FAILURE_BREAK_IN} of 16. Choose a deployment and a period before the break-in, and let the thief try.`,
    ),
    h('div', { class: 'controls' }, control('fl-kind', 'Deployment', selectWrap(kind)), control('fl-target', 'Backdate the note to', selectWrap(target))),
    h('div', { class: 'action-row' }, run),
    out,
    note('caveat', 'Bellare and Miner say it plainly: a signer who simply does not delete old keys can sign for the past whenever it likes. Forward security protects an honest signer from a later thief; it does not stop a signer from backdating its own signatures.'),
    threatModel({
      attacker: 'A thief who copies memory (and, in one case, a swap file) once, at period 10.',
      access: 'Whatever the deployment left behind, and every public value.',
      trusted: 'Ed25519 and SHA-256.',
      success: 'A signature for a period before 10 that the deployment’s verifier accepts.',
      notShown: 'How to erase reliably (locked memory, no swap, hardware tokens) — engineering this page can only point at.',
    }),
  );
  go();
}
