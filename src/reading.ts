import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const ANDERSON = '10.48456/tr-549';
const BM = '10.1007/3-540-48405-1_28';
const KRAWCZYK = '10.1145/352600.352617';
const IR = '10.1007/3-540-44647-8_20';
const MMM = '10.1007/3-540-46035-7_27';
const RFC8032 = '10.17487/RFC8032';
const BY = '10.1007/3-540-36563-X_1';
const BDH = '10.1007/978-3-642-25405-5_8';
const CHK = '10.1007/3-540-39200-9_16';
const RFC8391 = '10.17487/RFC8391';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [ANDERSON]: 'Anderson (1997 talks, TR-549)',
  [BM]: 'Bellare and Miner (CRYPTO 1999)',
  [KRAWCZYK]: 'Krawczyk (ACM CCS 2000)',
  [IR]: 'Itkis and Reyzin (CRYPTO 2001)',
  [MMM]: 'Malkin, Micciancio and Miner (EUROCRYPT 2002)',
  [RFC8032]: 'RFC 8032 (EdDSA)',
  [BY]: 'Bellare and Yee (CT-RSA 2003)',
  [BDH]: 'Buchmann, Dahmen and Hülsing (PQCrypto 2011)',
  [CHK]: 'Canetti, Halevi and Katz (EUROCRYPT 2003)',
  [RFC8391]: 'RFC 8391 (XMSS)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-timeline': [
    { paper: ANDERSON, why: 'Where the idea starts: talks in 1997 proposing a signing key that is updated each epoch, with the old one destroyed, to prevent the retrospective forgery of messages signed with keys from earlier epochs.' },
    { paper: BM, why: 'The definition this exhibit tests: the public key stays fixed, the secret key is updated at the start of each period and the previous one deleted, so exposing the current key does not let anyone forge signatures dated in the past.' },
  ],
  'panel-tree': [
    { paper: BM, why: 'The binary certification tree of Section 3.4, built here as written: each key certifies its two children, a parent’s secret is deleted once its children are certified, and the secret key and signature grow with the logarithm of the number of periods. Section 3.1’s simple scheme, one key pair per period, is the starting point.' },
    { paper: KRAWCZYK, why: 'Forward-secure signatures from any ordinary signature scheme, where only the signer’s non-secret memory grows with the number of periods: certify the period keys, then delete the key that certified them.' },
    { paper: IR, why: 'A forward-secure scheme with no tree, whose signing and verifying cost about the same as ordinary Guillou–Quisquater signatures — described on this page, not built.' },
    { paper: MMM, why: 'Composes any signature schemes into forward-secure ones and removes the need to fix the number of periods in advance; the generic, tree-shaped descendant of the construction drawn here.' },
    { paper: RFC8032, why: 'Ed25519, the ordinary signature scheme at every node of the tree. Its Section 7.1 test vectors are the lab’s known-answer tests.' },
  ],
  'panel-decrypt': [
    { paper: ANDERSON, why: 'Records Adam Back’s 1996 suggestion that a decryption key be updated each epoch and the old one destroyed, so that a compromise does not expose traffic encrypted in earlier epochs.' },
    { paper: BY, why: 'Forward-secure pseudorandom generators as the central primitive: each step yields an output block and a new state, and the old state is dropped. They also show that RC4’s state update is easily reversed, so RC4 is not forward secure.' },
    { paper: BDH, why: 'Section 4.2 makes XMSS forward secure with the generator this exhibit runs, FsGen(State) = (f_State(0) ‖ f_State(1)), storing the current state instead of the seed. Here f is HMAC-SHA-256.' },
    { paper: CHK, why: 'The first non-trivial forward-secure public-key encryption, from binary tree encryption under the decisional bilinear Diffie–Hellman assumption, with every parameter growing at most logarithmically. Its Section 3.2 describes the trivial scheme with one key pair per period, which is the one this exhibit runs.' },
  ],
  'panel-failures': [
    { paper: BM, why: 'Notes that a signer could backdate its own signatures simply by not deleting previous keys: forward security assumes the erasure really happens.' },
    { paper: RFC8391, why: 'Sections 3.1.7 and 4.1.11 describe key generation in which one random seed is stored as the private key and every key is recomputed from it whenever needed — the pattern of the kept-seed deployment.' },
    { paper: BDH, why: 'The forward-secure variant of XMSS keeps the generator’s current state in the secret key instead of the seed, which is exactly what the kept-seed deployment does not do.' },
  ],
  'panel-future': [
    { paper: BM, why: 'Forward security separates documents dated before a key exposure from those dated after it, and promises nothing about the second kind.' },
  ],
  challenge: [
    { paper: BM, why: 'The scheme every game runs: the certification tree with Ed25519 at every node, grown and erased by their rules up to the break-in.' },
    { paper: RFC8391, why: 'Where a kept seed comes from in practice: key generation that stores one seed and recomputes every key from it.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-timeline': 'The break-in timeline',
  'panel-tree': 'Inside the key tree',
  'panel-decrypt': 'Forward-secure decryption',
  'panel-failures': 'When erasure fails',
  'panel-future': 'Past safe, future lost',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
