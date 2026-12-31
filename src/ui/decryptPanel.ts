import { decryptRun, ENC_NOTES, type DecryptRun } from '../fs/scenarios';
import { ENC_PERIODS } from '../fs/encrypt';
import { DEFAULT_BYTES } from '../rng';
import { control, evidenceRetired, h, note, panelIntro, rawData, select, selectWrap, threatModel, toneChip, verdict } from './dom';

const opened = (pt: string | null, key: string): HTMLElement =>
  pt === null ? toneChip('optimal', 'cannot open', `${key}-sealed`) : toneChip('alarm', `reads “${pt}”`, `${key}-read`);

export function renderDecryptPanel(root: HTMLElement): void {
  const pick = select('dc-break', Array.from({ length: ENC_PERIODS }, (_, i) => [String(i), `Period ${i}`]), '3');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'dc-run' }, 'Break in and try every ciphertext');
  const out = h('div', { id: 'dc-out', 'aria-live': 'polite' });
  let shown: string | null = null;
  let busy = false;

  function draw(r: DecryptRun): void {
    const thiefRead = r.rows.filter((x) => x.thief !== null).map((x) => x.period);
    const pastRead = thiefRead.filter((p) => p < r.breakIn).length;
    const futureAll = r.rows.filter((x) => x.period >= r.breakIn).every((x) => x.thief === x.note);
    const chain = h('ol', { class: 'state-chain', id: 'dc-chain', role: 'list', 'aria-label': 'The generator’s states, oldest first' },
      ...Array.from({ length: ENC_PERIODS }, (_, i) => {
        const kind = i < r.breakIn ? 'erased' : i === r.breakIn ? 'stolen' : 'derivable';
        return h('li', { class: `state-cell state-${kind}`, 'data-state': kind },
          h('span', { class: 'state-name' }, `State ${i}`),
          h('span', { class: 'state-word' }, kind === 'erased' ? 'erased' : kind === 'stolen' ? 'stolen' : 'thief computes it'));
      }));
    const oneState = r.heldPerPeriod.every((n) => n === 1);
    out.replaceChildren(
      h('p', {}, `The receiver ran period by period: in each one it opened that period’s note, then stepped its state forward and dropped the old one. In period ${r.breakIn} it holds one 32-byte value, State ${r.breakIn}: `, h('code', { 'data-field': 'stolen-state' }, r.stolenState.slice(0, 16) + '…'), '. The thief copies it.'),
      h('p', { 'data-field': 'held' }, oneState
        ? `Secrets held by the receiver in periods 0 to ${ENC_PERIODS - 1}: ${r.heldPerPeriod.join(', ')} — one state at a time, never State 0 after period 0.`
        : `Unexpected: the receiver held ${r.heldPerPeriod.join(', ')} secrets across the periods.`),
      chain,
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Who can open each period’s ciphertext', tabindex: '0' },
        h('table', { class: 'compare-table', id: 'dc-grid' },
          h('caption', { class: 'sr-caption' }, `Who can open the note sent in each period, with the break-in at period ${r.breakIn}`),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Period'), h('th', { scope: 'col' }, 'The receiver, during that period'), h('th', { scope: 'col' }, 'The thief, after the break-in'), h('th', { scope: 'col' }, `The receiver at the break-in, holding State ${r.breakIn} only`))),
          h('tbody', {}, ...r.rows.map((x) => h('tr', { 'data-period': String(x.period), class: x.period === r.breakIn ? 'row-mine' : undefined },
            h('th', { scope: 'row' }, String(x.period)),
            h('td', { 'data-receiver-then': String(x.receiverThen !== null) }, x.receiverThen === null ? toneChip('alarm', 'cannot open', 'own-sealed') : toneChip('optimal', `reads “${x.receiverThen}”`, 'own-read')),
            h('td', { 'data-thief': String(x.thief !== null) }, opened(x.thief, 'thief')),
            h('td', { 'data-receiver-at-break-in': !x.sentByBreakIn ? 'not-sent' : String(x.receiverAtBreakIn !== null) },
              !x.sentByBreakIn ? h('span', {}, 'not sent yet') : x.receiverAtBreakIn === null ? h('span', {}, 'cannot open either') : h('span', {}, `reads “${x.receiverAtBreakIn}”`)),
          ))),
        ),
      ),
      pastRead === 0 && futureAll && oneState
        ? verdict('alarm', `The thief read the ${ENC_PERIODS - r.breakIn} notes for periods ${r.breakIn} to ${ENC_PERIODS - 1} and none of the ${r.breakIn} before.`)
        : verdict('fail', `Unexpected: the thief read ${pastRead} note(s) from before the break-in.`),
      h('p', {}, 'The last column is the price: at the break-in the receiver holds the same single state as the thief, and it cannot open the old notes either — it tried every key that state can produce. A forward-secure receiver must decrypt each period’s mail during that period, and keep what it needs under some other protection.'),
      h('p', { 'data-field': 'no-healing' }, `Nor does anything heal: the generator is deterministic, so the thief’s copy of State ${r.breakIn} yields every later period’s key, through period ${ENC_PERIODS - 1}. Forward security protects the past; recovering after a compromise needs fresh secrets the thief never saw — a new key pair, published authentically.`),
      rawData('dc-raw', 'The run as data (public keys, ciphertexts, the stolen state)', r),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', pastRead === 0 && futureAll && oneState ? 'past-sealed-future-read' : 'past-read');
  }

  async function go(): Promise<void> {
    if (busy) return;
    busy = true;
    run.setAttribute('disabled', '');
    out.setAttribute('aria-busy', 'true');
    const r = await decryptRun(Number(pick.value), DEFAULT_BYTES);
    out.removeAttribute('aria-busy');
    run.removeAttribute('disabled');
    busy = false;
    shown = pick.value;
    draw(r);
  }
  pick.addEventListener('change', () => {
    if (shown === null || pick.value === shown) return; // re-selecting the shown period keeps the result
    const was = shown;
    shown = null;
    out.replaceChildren(evidenceRetired(`The result that was here was for a break-in at period ${was}. You changed the period, so it was retired. Press “Break in and try every ciphertext” to run it again.`));
  });
  run.addEventListener('click', () => void go());

  root.replaceChildren(
    panelIntro(
      'Forward-secure decryption',
      'The same idea protects stored secrets. Here a receiver publishes eight public keys, one per period, and senders encrypt each note to the current period’s key with X25519, HKDF and AES-256-GCM. The eight private keys are never stored. They come out of a forward-secure generator: a 32-byte state that steps forward once per period through HMAC-SHA-256, and gives off that period’s private key on the way. The receiver below is a sequential process that holds only its current state and drops the old one at each step (dropping a reference — the page cannot wipe memory).',
      `Notes sent: ${ENC_NOTES.map((n, i) => `${i}: “${n}”`).join(', ')}. Pick when the thief breaks in.`,
    ),
    h('div', { class: 'controls' }, control('dc-break', 'The thief breaks in during', selectWrap(pick))),
    h('div', { class: 'action-row' }, run),
    out,
    note('info', 'Each step is State → (next State, this period’s key) = (HMAC(State, 0), HMAC(State, 1)) — the forward-secure generator that Buchmann, Dahmen and Hülsing use to make XMSS forward secure. Why the past stays sealed: if HMAC-SHA-256 keyed by the state is a pseudorandom function, each step’s two outputs look independent and random to anyone without that state, so a later state reveals nothing usable about earlier outputs (Bellare and Yee’s forward-secure generator) — provided the old states were really deleted. It is a pseudorandomness argument, not only “HMAC cannot be inverted”.'),
    note('caveat', 'Two things this exhibit assumes and does not show. The eight public keys must reach senders authentically: a sender handed substituted keys encrypts to whoever substituted them. And X25519 + HKDF + AES-256-GCM here is this lab’s own composition — not interoperable HPKE (RFC 9180), and not a proof of chosen-ciphertext security.'),
    note('caveat', `Publishing one key per period is the simple scheme Bellare–Miner and Canetti–Halevi–Katz both describe first: forward secure, but the public key grows with the number of periods (${ENC_PERIODS} × 32 bytes here). Canetti, Halevi and Katz built the first scheme whose sizes grow only logarithmically, from a binary tree of identity-based encryption over a pairing-friendly curve. This lab does not build it.`),
    threatModel({
      attacker: 'A thief who copies the receiver’s memory once and has recorded every ciphertext ever sent.',
      access: 'The state held at the break-in; all public keys and ciphertexts.',
      trusted: 'X25519, HKDF-SHA-256, AES-256-GCM, HMAC-SHA-256 as a pseudorandom function; that old states were erased; that senders have the authentic public keys.',
      success: 'Reading a note sent before the break-in.',
      notShown: 'Messaging protocols that ratchet per message (see Ratchet Wire) and forward-secure logs (see Envelope KMS).',
    }),
  );
}
