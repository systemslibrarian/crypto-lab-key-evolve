import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createKeyGame, EXERCISES, SIGN_LIMIT, type ExerciseId, type KeyAnswer } from './challenge/key-game';
import { withReading } from './reading';

export const PYTHON_WORKED = `import hashlib

CERT = b"key-evolve/cert/v1\\x00"
MSG = b"key-evolve/msg/v1\\x00"
SEED = b"key-evolve/kept-seed/v1\\x00"
NOTE = b"backdated deed"


def signed(t):
    # The bytes a leaf signs for period t.
    return (MSG + t.to_bytes(4, "big") + NOTE).hex()


def forge(oracle) -> dict:
    v = oracle.steal()
    depth, b = v["depth"], v["breakIn"]
    leaf = lambda t: format(t, f"0{depth}b")
    old = v["swapCopy"]
    if old is not None:
        # A whole earlier state survived: sign in its own period, with its own chain.
        t = old["period"]
        s = oracle.sign(old["alive"][leaf(t)], signed(t))
        return {"period": t, "message": NOTE.hex(), "chain": old["chain"], "signature": s["signature"]}
    seed = v["stolen"]["keptSeed"]
    if seed is not None:
        # Every node's secret is SHA-256(label, seed, name): rebuild period 0's path.
        secret = lambda w: hashlib.sha256(SEED + bytes.fromhex(seed) + bytes([len(w)]) + w.encode()).hexdigest()
        chain = []
        for level in range(depth):
            w = leaf(0)[:level]
            left = oracle.sign(secret(w + "0"), "")["public"]
            right = oracle.sign(secret(w + "1"), "")["public"]
            cert = CERT + bytes([len(w)]) + w.encode() + bytes.fromhex(left) + bytes.fromhex(right)
            chain.append({"left": left, "right": right, "cert": oracle.sign(secret(w), cert.hex())["signature"]})
        s = oracle.sign(secret(leaf(0)), signed(0))
        return {"period": 0, "message": NOTE.hex(), "chain": chain, "signature": s["signature"]}
    # Nothing covers the past: sign with the stolen leaf and claim the period before.
    st = v["stolen"]
    s = oracle.sign(st["alive"][leaf(st["period"])], signed(b - 1))
    return {"period": b - 1, "message": NOTE.hex(), "chain": st["chain"], "signature": s["signature"]}
`;

export const PYTHON_CONTROL = `MSG = b"key-evolve/msg/v1\\x00"
NOTE = b"backdated deed"


def forge(oracle) -> dict:
    # Control: sign for the break-in period itself. Valid - but not in the past.
    v = oracle.steal()
    st = v["stolen"]
    t = st["period"]
    leaf = format(t, f"0{v['depth']}b")
    s = oracle.sign(st["alive"][leaf], (MSG + t.to_bytes(4, "big") + NOTE).hex())
    return {"period": t, "message": NOTE.hex(), "chain": st["chain"], "signature": s["signature"]}
`;

export const PYTHON_STARTER = `MSG = b"key-evolve/msg/v1\\x00"
NOTE = b"backdated deed"


def forge(oracle) -> dict:
    v = oracle.steal()
    # v["breakIn"]: the period you broke in (8 to 15); v["depth"]: 4 levels, 16 periods.
    # v["publicKey"]: the root's Ed25519 public key; v["verifier"]: "bound" or "unbound".
    # v["stolen"]: the signer's state at the break-in -
    #   "period", "alive" {node name: 32-byte secret, hex}, "chain" (the current
    #   leaf's certificate chain), "pending" (unbound only), "keptSeed" (or None).
    # v["swapCopy"]: an older state found in swap, or None.
    # oracle.sign(secret, message) returns {"public", "signature"} (Ed25519, hex).
    st = v["stolen"]
    t = st["period"]
    leaf = format(t, f"0{v['depth']}b")
    s = oracle.sign(st["alive"][leaf], (MSG + t.to_bytes(4, "big") + NOTE).hex())
    # TODO: this signs for the break-in period. You need a period below v["breakIn"].
    return {"period": t, "message": NOTE.hex(), "chain": st["chain"], "signature": s["signature"]}
`;

const JS_WORKED = `async function forge(oracle) {
  // The page runs Python only; this JavaScript sketch covers the swap-copy and relabel branches.
  // The full program, kept seed included, is src/challenge/strategies.ts.
  const v = await oracle.steal();
  const st = v.swapCopy ?? v.stolen;
  const t = v.swapCopy ? st.period : v.breakIn - 1;
  const leaf = st.period.toString(2).padStart(v.depth, '0');
  const label = Array.from(new TextEncoder().encode('key-evolve/msg/v1'), (b) => b.toString(16).padStart(2, '0')).join('');
  const msg = label + '00' + t.toString(16).padStart(8, '0') + '6261636b64617465642064656564';
  const s = await oracle.sign([st.alive[leaf], msg]);
  return { period: t, message: '6261636b64617465642064656564', chain: st.chain, signature: s.signature };
}`;
const JS_CONTROL = `async function forge(oracle) {
  const v = await oracle.steal();
  const st = v.stolen;
  const leaf = st.period.toString(2).padStart(v.depth, '0');
  const label = Array.from(new TextEncoder().encode('key-evolve/msg/v1'), (b) => b.toString(16).padStart(2, '0')).join('');
  const s = await oracle.sign([st.alive[leaf], label + '00' + st.period.toString(16).padStart(8, '0') + '6261636b64617465642064656564']);
  return { period: st.period, message: '6261636b64617465642064656564', chain: st.chain, signature: s.signature };
}`;
const starter = `async function forge(oracle) {
  const v = await oracle.steal();
  const st = v.stolen;
  const leaf = st.period.toString(2).padStart(v.depth, '0');
  const label = Array.from(new TextEncoder().encode('key-evolve/msg/v1'), (b) => b.toString(16).padStart(2, '0')).join('');
  const s = await oracle.sign([st.alive[leaf], label + '00' + st.period.toString(16).padStart(8, '0') + '6e6f7465']);
  return { period: st.period, message: '6e6f7465', chain: st.chain, signature: s.signature };
}`;

const apiHint = 'async function forge(oracle) returns { period, message, chain, signature }. await oracle.steal() returns the stolen state; await oracle.sign([secret, message]) signs with Ed25519.';
const pythonApiHint = `def forge(oracle) -> dict: return {"period": int, "message": hex, "chain": [...], "signature": hex}. oracle.steal() returns the view (no arguments). oracle.sign(secret, message) takes a 32-byte secret and a message, as bytes or hex, and returns {"public": hex, "signature": hex}; at most ${SIGN_LIMIT} calls per game. The chain must be in the stolen state's format: {"left", "right", "cert"} per level, or {"key", "cert"} when the verifier is "unbound".`;

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def forge(oracle) -&gt; dict</code>. It returns <code>{"period", "message", "chain", "signature"}</code>: a signature for a period before the break-in.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>v = oracle.steal()</code>, <code>s = oracle.sign(secret, message)</code>. A program that starts with <code>async def</code> must write <code>await</code> before each call.'],
  ['Return shapes', 'Byte strings travel as hex text (<code>bytes.hex()</code>, <code>bytes.fromhex()</code>); <code>oracle.sign</code> also accepts bytes. Node names are strings of 0s and 1s: the root is <code>""</code>, period t\'s leaf is <code>format(t, "04b")</code>.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'Use hashlib and bytes for the encodings; oracle.sign does the Ed25519 arithmetic. The byte helpers the shared workspace offers are not needed here.';
    helpers.dataset.labReference = 'key-evolve';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'key-evolve';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string; control: string }>> = {
  erased: { best: '0%', why: 'The honest tree. The stolen secrets — the current leaf and unexpanded right children — cover only the break-in period and later. Claiming an earlier period with the stolen chain fails at the certificate where the two paths part; anything else needs an Ed25519 forgery.', control: 'Success 0%: a valid signature, for the break-in period.' },
  'swap-copy': { best: '100%', why: 'The scheme is honest, but an earlier state survived in swap. Its leaf and chain sign for its own period, before the break-in, and every verifier accepts — the signature is genuine.', control: 'Success 0%.' },
  'kept-seed': { best: '100%', why: 'Every node secret is computed from a seed the signer kept. The seed rebuilds period 0’s leaf and the owner’s own certificates, byte for byte.', control: 'Success 0%.' },
  unbound: { best: '100%', why: 'Certificates vouch for keys, not positions, and the verifier never follows the period’s bits. The stolen leaf signs “period b − 1” and its own chain still checks out.', control: 'Success 0%.' },
};

function exercise(id: ExerciseId): StudentExercise<KeyAnswer> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description: `A signer with Bellare–Miner’s tree of Ed25519 keys, 16 periods: ${ex.label.toLowerCase()}. You broke in during a period from 8 to 15. Produce a signature its verifier accepts for an earlier period.`,
    inputHint: 'oracle.steal() returns the public key, the break-in period and everything the signer held; oracle.sign(secret, message) is an Ed25519 helper.',
    apiHint,
    metric: {
      kind: 'forgery',
      explanation: `Success rate = games in which the verifier accepts your signature for a period before the break-in ÷ games. Each game makes a new key and a new break-in period. The 95% interval is the Wilson interval. The best possible success here is ${e.best}.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: 'Each game is real: fresh Ed25519 keys for every node, the tree grown and erased by Bellare and Miner’s rules up to the break-in, and the exercise’s own verifier deciding your answer.',
      budget: `One call of steal (it may be repeated) and at most ${SIGN_LIMIT} calls of sign in each game.`,
      predict: 'Before you run: in which deployments can a thief sign for the past, and in which of those would the correct verifier also accept the signature?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_WORKED,
      pythonSource: PYTHON_WORKED,
      title: 'Use an old copy, rebuild from the seed, or relabel the stolen leaf',
      prediction: `Success ${e.best}.`,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_CONTROL,
        title: 'Control: sign for the break-in period itself',
        prediction: e.control,
        explanation: 'The control always makes a valid signature — the thief owns the present and the future. It never wins, because the game asks for the past.',
      },
    },
    createGame: () => createKeyGame(id),
  };
}

export const keyExercises: readonly StudentExercise<KeyAnswer>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountKeyChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: keyExercises,
    kind: 'Forge',
    level: 'Intermediate',
    goal: 'Write a Python program that breaks into a forward-secure signer and backdates a signature to before the break-in — and find out which deployments let you.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'A forward-secure key promises that a thief who breaks in today cannot sign for yesterday. You are that thief. You get everything the signer holds at the break-in; in three exercises the deployment left something more behind.',
    rules: `Your program may call oracle.steal() and up to ${SIGN_LIMIT} calls of oracle.sign(secret, message), and must return {"period", "message", "chain", "signature"}. You win when the exercise's verifier accepts it for a period before the break-in. A malformed call or answer, too many signs, an error or a timeout stops the whole batch.`,
    runtimeHint: 'Each game runs your program again from the start, with a new key and a new break-in. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows, for each game, the break-in period, the period you claimed and whether the verifier accepted it.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict for each exercise whether a thief can sign for a period before the break-in.',
        'Run the starter, the worked program and the control on each exercise. Do the results match your predictions?',
        'For the two exercises where the signature is genuinely the owner’s key at work, explain why no verifier could catch it.',
        'Exhibit 05 shows what the thief can do after the break-in in every exercise. Say what has to happen outside the scheme to stop it.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates, and one paragraph on what forward security protects and what it cannot.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-key-evolve/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 16,
    maxTrials: 1000,
    pythonKit: { href: 'key-evolve-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'key-evolve-backdating-experiment.json',
    onMount: adaptQuickReference,
  });
}
