import { FUTURE_BREAK_IN, FUTURE_TARGET, PAST_TARGET, futureRun } from '../fs/scenarios';
import { DEFAULT_BYTES } from '../rng';
import { checkList } from './checks';
import { h, note, panelIntro, rawData, threatModel, verdict } from './dom';

export const NEGATIVE_CLAIM =
  'Forward security on this page protects only the periods before the break-in. A thief holding the state from period i signs for period i and every later period, and those signatures pass every check the verifier makes — the scheme has no way to tell them from the owner’s until the public key is revoked.';

export function renderFuturePanel(root: HTMLElement): void {
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'fu-run' }, `Break in at period ${FUTURE_BREAK_IN}, then sign for periods ${FUTURE_TARGET} and ${PAST_TARGET}`);
  const out = h('div', { id: 'fu-out', 'aria-live': 'polite' });
  run.addEventListener('click', () => {
    const r = futureRun(DEFAULT_BYTES);
    const allGreen = r.future.checks.every((c) => c.enforced && c.ok);
    out.replaceChildren(
      h('section', { class: 'round-block', 'aria-label': `The thief’s note for period ${FUTURE_TARGET}` },
        h('h3', {}, `Period ${FUTURE_TARGET}: “${r.future.message}”`),
        checkList('fu-checks', r.future.checks, `The verifier’s checks on the period-${FUTURE_TARGET} signature`),
        allGreen && r.future.accepted
          ? verdict('alarm', 'VALID — AND FORGED BY THE THIEF. Every check passed; the owner never signed this.')
          : verdict('fail', 'A CHECK FAILED.'),
        allGreen && r.future.accepted
          ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What forward security does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM))
          : '',
      ),
      h('section', { class: 'round-block', 'aria-label': `The thief’s note for period ${PAST_TARGET}` },
        h('h3', {}, `Period ${PAST_TARGET}: “${r.past.message}”`),
        r.past.accepted
          ? verdict('alarm', 'ACCEPTED — the past was forged.')
          : verdict('pass', `REFUSED — period ${PAST_TARGET} is before the break-in, and its keys were erased.`),
      ),
      rawData('fu-raw', 'Both attempts as data', r),
    );
    const [fv, pv] = out.querySelectorAll('.verdict');
    fv?.setAttribute('data-verdict', allGreen && r.future.accepted ? 'all-checks-passed-forged' : 'failed');
    pv?.setAttribute('data-verdict', r.past.accepted ? 'past-forged' : 'past-refused');
  });
  root.replaceChildren(
    panelIntro(
      'Past safe, future lost',
      `The honest tree, 16 periods. A thief breaks in during period ${FUTURE_BREAK_IN} and then writes two notes: one dated period ${FUTURE_TARGET}, one dated period ${PAST_TARGET}.`,
      'Nothing in the signature says who made it. The thief’s period-11 key was certified by a secret the owner really held, exactly as the owner would have done it.',
    ),
    h('div', { class: 'action-row' }, run),
    out,
    note('caveat', 'A period is a label, not a time. The verifier authenticates the period number inside the signature — not the moment it was made. “Period 5 is safe” assumes the honest signer moved on schedule and that period 5’s secrets were gone before the break-in; nothing on this page witnesses either. Revocation is outside the scheme too: it needs an authenticated cutoff (“accept nothing for period 7 or later”) from a source verifiers trust, and a new key. Evidence that a document existed by a given time is a different tool — a trusted timestamp, as in ', h('a', { href: 'https://systemslibrarian.github.io/crypto-lab-timestamp-chain/', target: '_blank', rel: 'noopener noreferrer' }, 'Timestamp Chain'), '.'),
    threatModel({
      attacker: `A thief with the signer’s state from period ${FUTURE_BREAK_IN}.`,
      access: 'That state and every public value.',
      trusted: 'Everything the scheme relies on, all working as designed.',
      success: 'A signature the verifier accepts for some period.',
      notShown: 'The remedy, which lives outside the scheme: notice the break-in, publish an authenticated cutoff (revoke the public key, or name the last honest period) through a channel verifiers trust, and issue a new key. Until then every later period belongs to the thief as much as to the owner. Also not shown: trusted time — a period number says which key signed, not when.',
    }),
  );
}
