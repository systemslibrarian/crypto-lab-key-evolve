# Build brief — crypto-lab-key-evolve

Written 31 December 2026, before the build, by the session that built the lab. No brief for this
lab existed in the 2026-11-23 brief set. It was written from the owner's "labs still to build"
roadmap line **"Forward-secure signatures and encryption: keys that update so a stolen key can't
sign or read the past"**, whose note says Envelope KMS has only a forward-secure log and Ratchet Wire
is messaging. The shape follows the 2026-11-23 briefs and the self-written
`crypto-lab-vault-recovery` brief. `_MASTER-TEMPLATE.md` (catalog repo, `audits/`) is the binding
spec for build, teach, look, accessibility, README and deploy; this brief supplies only the
lab-specific facts.

---

## PRE-FLIGHT (what was checked, and what was found)

1. **Name.** `systemslibrarian/crypto-lab-key-evolve` existed as an empty repository. No card titled
   "Key Evolve" is in the hub `CATALOG.md` or `corpus/labs.jsonl` (checked 2026-12-31).
2. **Neighbours read in the hub corpus (2026-12-31), so as not to re-teach them.** A search of
   `corpus/labs.jsonl` for "forward-secure", "forward secure", "puncturable", "key evolution",
   "key-insulated" and "forward security" matched four labs: `drbg-arena`, `noise-pipe`,
   `envelope-kms` and `tls-handshake`. What the closest ones teach:
   - `crypto-lab-envelope-kms` has a key-evolving audit log (its exhibit S02): an integrity-only
     HMAC log whose key evolves, a compromise modelled just before a period c, an earlier rewrite
     rejected, and forgery shown from c onward. Its card note calls it a teaching adaptation, not
     Bellare–Yee's exact construction. **This lab does not re-teach the forward-secure MAC log.** It
     uses Bellare–Yee's forward-secure generator only to evolve *decryption* keys, and links there.
   - `crypto-lab-ratchet-wire` teaches forward secrecy in messaging (the Double Ratchet with X25519
     and a hybrid ML-KEM setup). This lab is about long-lived keys that sign or receive across
     periods, not about a conversation; it links there.
   - `crypto-lab-noise-pipe` and `crypto-lab-tls-handshake` get forward secrecy from ephemeral
     Diffie–Hellman in a handshake. Not repeated.
   - `crypto-lab-lms-ledger`, `crypto-lab-lms-xmss` and `crypto-lab-sphincs-ledger` teach hash-based
     signatures: one-time keys spent once, a Merkle tree, the state counter, and (SPHINCS+) the
     stateless alternative. Their cards say nothing about forward security. Stateful hash-based
     schemes are where forward security is most often assumed, so this lab says exactly what decides
     it there — whether the stored secret can regenerate the past one-time keys (RFC 8391 §3.1.7 and
     §4.1.11 store one seed S and recompute every key from it; the 2011 XMSS paper's forward-secure
     variant stores an evolving state instead) — and links to those labs for the signatures
     themselves. No WOTS+, LM-OTS or Merkle signing is rebuilt here.
   - `crypto-lab-key-lifecycle` shows that rotating an AES key does not help when an old key was
     copied. This lab shows the scheme-level version: a key that evolves by itself, and the copy that
     defeats it.
   - `crypto-lab-ed25519-forge` teaches Ed25519 itself. Ed25519 is used here as a black box.
3. **Port.** 4773, assigned by the coordinating session for this build (pinning it in the catalog's
   `tools/playwright-ports.json` is the catalog session's step). Never 4173.
4. **Accent.** `#da81d1` (orchid) on the dark theme, `#a8449e` for the light audit palette. Chosen
   as the candidate farthest in CIELAB from every hex accent in the hub corpus plus the labs being
   built this week (2026-12-31); the nearest are `#c58cf5` (Secure Aggregation) and `#e881f8`
   (Verifiable Ballot), both bluer. None of the related labs (LMS Ledger `#3ddc84`, Key Lifecycle
   `#4dd6bf`, Ed25519 Forge `#ae3f22`) is near it. Contrast: `#da81d1` is 7.1:1 against the top bar
   `#0b1512` and 6.8:1 under its ink `#2c0a28`; `#a8449e` is 3.5:1 against the bar and carries white
   text at 5.3:1.

---

## NEW DEMO BRIEF

- Repo name:         crypto-lab-key-evolve
- Short name (H1):   Key Evolve
- Subtitle:          Forward-secure signatures · forward-secure encryption · Bellare–Miner tree · erasure
- One-liner:         A signing key and a decryption key that change every period and erase the old ones: Bellare–Miner's binary certification tree built from real Ed25519 keys, and per-period X25519 keys drawn from a forward-secure generator (the XMSS paper's FsGen over HMAC-SHA-256), each broken into at a chosen period so you can watch which periods a thief can sign for or read — and the backups, kept seeds and unbound certificates that hand the past back.
- Concept to teach:  Forward security protects the past and only the past. After a break-in at period i the thief signs and decrypts in period i and every later one until the key is replaced; what it cannot do is sign for or read periods before i — and only because the keys for those periods were really erased and nothing it stole can regenerate them.
- Primitives/spec:   Ed25519 (RFC 8032; `@noble/curves` 2.5.2), Bellare–Miner binary certification tree (CRYPTO 1999 §3.4), X25519 (RFC 7748; `@noble/curves`), HMAC-SHA-256 (RFC 2104/4231; `@noble/hashes` 2.5.1), forward-secure generator FsGen (Buchmann–Dahmen–Hülsing 2011 §4.2; Bellare–Yee 2003 Construction 2.2), HKDF-SHA-256 (RFC 5869), AES-256-GCM (WebCrypto).
- Level:             intermediate
- Accent (--accent): #da81d1 (light audit palette #a8449e)
- Favicon emoji:     ⏳
- In scope:          see SCOPE
- Non-goals:         see SCOPE

GitHub "About" line: Browser-based forward-secure signatures and encryption — a static Ed25519 key, Bellare–Miner's certification tree of Ed25519 keys and per-period X25519 keys from a forward-secure generator side by side, with a break-in at a period you choose, real forgeries and decryptions on both sides of it, and the backup copy that hands the past back.

---

## FACTS (tests are written from these, not from the code)

1. **The notion.** Bellare and Miner (CRYPTO 1999, §1): the public key is fixed, the secret key is
   updated each period, and compromise of the current key does not let an adversary forge
   signatures "pertaining to the past". Anderson (TR-549, which records his 1997 Eurocrypt rump
   session and ACM CCS invited talk) proposed forward-secure signatures "to prevent the retrospective
   forgery of messages signed using keys belonging to earlier epochs".
2. **The trivial schemes.** Bellare–Miner §3.1 generate T key pairs, publish all T public keys and
   delete s_{j−1} on entering period j: forward secure, but keys linear in T. Canetti–Halevi–Katz
   §3.2 give the same "trivial solution" for public-key encryption and name its drawback: an N-fold
   increase in public-key size, secret-key size and key-generation time.
3. **The tree scheme.** Bellare–Miner §3.4: a binary tree with T leaves; each key certifies its two
   children; the leaves sign messages, the root public key is the scheme's public key. In period j
   the alive secrets are the leaf's and those of right children not yet expanded; on update the
   signer deletes the leaf, climbs to the first node whose left child is on the path, and expands
   its right child down to the next leaf, deleting each parent's secret as soon as its two children
   are certified. Secret key and signature are linear in lg T.
4. **Honest signer assumption.** Bellare–Miner §1: the signer itself could "forge" old time-stamps by
   simply not deleting previous keys. Forward security is a property of erasure.
5. **Forward-secure generator.** Bellare–Yee (CT-RSA 2003) Construction 2.2: state St; next(St) =
   (output, new state) from one call of a standard generator. Buchmann–Dahmen–Hülsing (PQCrypto 2011)
   §4.2 make XMSS forward secure with FsGen(State_{i−1}) = (f_{State_{i−1}}(0) ‖ f_{State_{i−1}}(1)) =
   (State_i ‖ Out_i), and store State_i in the secret key instead of the seed.
6. **RFC 8391 key generation.** §3.1.7 and §4.1.11 describe a method in which a random n-byte string S
   "is stored as private key" and every element is recomputed as PRF(S, i) "whenever needed". A key
   stored that way can regenerate every earlier one-time key.
7. **CHK's contribution.** Canetti–Halevi–Katz (EUROCRYPT 2003): the first non-trivial forward-secure
   public-key encryption, from binary tree encryption under the decisional bilinear Diffie–Hellman
   assumption; all parameters grow at most logarithmically with the number of periods.

---

## SCHEME SPECIFICATION (this lab's own encodings)

**Signatures.** Depth D, T = 2^D periods numbered 0…T−1 (Bellare–Miner number them 1…T). Node
labels are bit strings; the root is "", children of w are w0 and w1; leaf j is j written in D bits,
most significant first. Each node has an Ed25519 key from a 32-byte secret drawn fresh.

- cert(w) = Ed25519.Sign(sk[w], "key-evolve/cert/v1" ‖ 0x00 ‖ byte(len w) ‖ ASCII(w) ‖ pk[w0] ‖ pk[w1])
- the leaf signs "key-evolve/msg/v1" ‖ 0x00 ‖ uint32be(j) ‖ m
- public key: (D, pk[""]); signature: (j, D chain links (left, right, cert), leaf signature) —
  4 + 128·D + 64 bytes, 452 bytes for D = 3.
- verify: 0 ≤ j < T; D links; parent := root; for each level ℓ verify the cert under parent over
  (prefix_ℓ, left, right), then parent := left if bit ℓ of j's label is 0 else right; finally strict
  RFC 8032 verification of the leaf signature under parent.
- key generation and update exactly as FACT 3. Key generation draws the root, then for each expanded
  node its left child's secret before its right child's.

**Broken deployments (Exhibit 04 and the Challenge), each isolated and labelled broken:**
- *Swap copy*: the honest scheme, plus a copy of the whole state from an earlier period s that
  survived in swap or a backup.
- *Kept seed*: node secrets derived as SHA-256("key-evolve/kept-seed/v1" ‖ 0x00 ‖ seed ‖ byte(len w)
  ‖ ASCII(w)) and the seed kept in the state "so the tree can be rebuilt" (the RFC 8391 §3.1.7 style).
- *Unbound certificate*: each key certifies each child separately over
  "key-evolve/cert-unbound/v1" ‖ 0x00 ‖ pk[child], the chain is a list of (key, cert), and the
  verifier walks it without positions: the period is only in the leaf's signed message.

**Encryption.** T = 8 periods. State_0 = 32 random bytes; Out_i = HMAC-SHA-256(State_i, 0x01),
State_{i+1} = HMAC-SHA-256(State_i, 0x00) (FsGen with f = HMAC-SHA-256). Period i's X25519 secret is
Out_i; the public key is the list of all eight X25519 public keys (the trivial scheme of FACT 2, as
Anderson's "large numbers of time-limited public keys"). Encrypt to period i: ephemeral X25519;
HKDF-SHA-256(ikm = shared secret, salt = epk ‖ pk_i, info = "key-evolve/enc/v1" ‖ uint32be(i),
L = 44) → AES-256 key ‖ 12-byte nonce; AES-256-GCM with AAD uint32be(i). The receiver in period i
holds only State_i.

---

## SCOPE — exhibits, in order

1. **The break-in timeline.** Sixteen periods, a break-in at a period you choose; a static Ed25519
   key and the forward-secure tree side by side; for every period the thief's real attempt and the
   real verifier's answer.
2. **Inside the key tree.** D = 3: the tree drawn with every node's state (secret alive, erased, not
   yet created); step the period and watch what is created and erased; sign, then verify one
   signature link by link. *Amended 31 Dec 2026 (review KE3):* the last period still signs; an
   explicit retirement erases every remaining secret and refuses later signing and updating.
3. **Forward-secure decryption.** Eight X25519 keys from FsGen; ciphertexts for every period; a
   break-in at a period you choose; which ones the thief opens, and that the honest receiver can no
   longer open the past either. *Amended 31 Dec 2026 (review KE1):* the receiver is a sequential
   object that holds only its current state, opens each period's note in that period and drops the
   old state; the run never holds State_0 or rebuilds an earlier state. The instructor's oracle
   (State_0 from the seeded source, the chain walked with node:crypto) lives in the tests only.
4. **When erasure fails.** Swap copy, kept seed, unbound certificate: each makes a real forgery for a
   period before the break-in that its deployment accepts; the correct scheme refuses the same move.
5. **Past safe, future lost.** The §4.1d fixture.
6. **Challenge.** Forge a signature for a period before the break-in.

Non-goals (said on the page and in the README): Canetti–Halevi–Katz binary tree encryption and any
pairing-based HIBE (no KAT source for this lab, and a pairing tree would be a second lab — the
encryption exhibit uses the trivial linear-size scheme and says so); the Bellare–Miner main scheme,
Itkis–Reyzin and other number-theoretic schemes (described, not built); MMM's unbounded composition;
key-insulated and intrusion-resilient schemes; puncturable encryption; revocation, which is what
actually ends the thief's future (described only — it needs an authenticated cutoff and a new key);
trusted time (a period is a label, not a witnessed time; see crypto-lab-timestamp-chain); a
persistent forward-only period counter and atomic state replacement (deployment requirements);
HPKE interoperability or a chosen-ciphertext proof for the X25519/HKDF/AES-GCM composition; hash-based one-time signatures (see the LMS and
XMSS labs); real erasure of memory (JavaScript cannot guarantee it — the lab models erasure by
dropping references and says so).

---

## SECURITY / CORRECTNESS INVARIANTS

1. Every verdict comes from running Ed25519/X25519/AES-GCM; no verdict is read from a flag.
2. The honest signer's state never holds the secret of a node whose leaves are all in the past (a
   test scans the state after every update).
3. Verification is strict: wrong length, out-of-range period, a chain of the wrong length or a
   malformed hex string is refused with a named reason, never thrown past the UI.
4. The thief in every exhibit gets exactly the state the signer holds at the break-in (plus the
   broken deployment's extra), and derives its keys by running code on it.
5. Broken deployments are never the default and are marked broken.
6. Decryption fails closed on a GCM tag mismatch; the period is bound into the AAD and the KDF.
7. The UI draws randomness with `crypto.getRandomValues`; tests inject seeded bytes.
8. (31 Dec 2026) The forward-secure receiver holds exactly one generator state, its current one, and
   the decryption exhibit is computed by that object alone. A retired signer holds no secret.

## EDGE CASES (each fails closed with a named message)

Period out of range; chain with too few or too many links; a cert under the wrong parent; a leaf
signature on another period; a malformed hex string; an update past the last period (the key is
exhausted); a ciphertext for another period; a tampered ciphertext. Added 31 Dec 2026: signing,
updating or retiring a retired key; a receiver asked to open a later period's ciphertext early, or
an earlier one it no longer holds a state for; a receiver update past the last period.

## EXTENSION SEAMS (marked `// [extension] point`, not built)

A `KeyEvolvingScheme` interface where Itkis–Reyzin or MMM could slot in; a `PeriodKeys` interface for
the encryption side where a CHK binary-tree scheme would replace the linear key list.

---

## ACCEPTANCE CHECKS — expected values derived independently

Published vectors (copied from the source, never from the implementation):

- **A. Ed25519**, RFC 8032 §7.1: TEST 1, 2, 3, 1024 (a 1023-byte message, sixteen SHA-512 blocks) and
  SHA(abc).
- **B. X25519**, RFC 7748 §6.1: Alice's public key `8520f009…aa9b4e6a`, shared secret `4a5d9d5b…1e161742`.
- **C. HMAC-SHA-256**, RFC 4231 test cases 6 and 7 (131-byte key, longer than one 64-byte block).
- **D. HKDF-SHA-256**, RFC 5869 A.1 and A.2 (A.2: 80-byte inputs, 82-byte output over three blocks).
- **E. AES-256-GCM**, GCM specification (McGrew and Viega) test case 16 (60-byte plaintext, AAD).

Brief author's computations (`/tmp/crypto-lab-key-evolve/indep/vectors.py`: the RFC 8032 §6 Python
illustration, an X25519 ladder written from RFC 7748 §5, and Python's `hmac`/`hashlib`; no code
shared with the lab). Test randomness: draw i is SHA-256("key-evolve test rng" ‖ uint32be(i)).

- **F.** D = 3, fresh key: root pk `d136e572d76a29c7f605a5992336d7190e94ce1b6e1a275750707bca6d00cf42`;
  root cert `d10c143e…d257b60d`.
- **G.** After five updates (period 5, leaf 101) the alive secrets are exactly those of `101` and `11`,
  and node `10`'s certificate on its children is `6c575137…1d48100b` (added after the first mutation
  run showed that the root certificate alone cannot catch a cert that omits the node's name — the
  root's name is empty).
- **H.** The period-5 leaf signature on "hello" is `6af43d37…db05aa08`; the signature verifies as
  period 5 and is refused as period 4; it is 452 bytes.
- **I.** FsGen from State_0 = SHA-256("key-evolve enc seed") = `bf4ae76b…c6d4cc5b`: Out_0 =
  `8366feb7…7c63cad6`, Out_7 = `4476b3a7…2a39f34a`, pk_0 = `ae6b53ab…b14f1a7d`, pk_7 = `e98266f8…7b3e984a`,
  State_3 = `01ffe749…eb2d7d9b`.
- **J. Challenge predictions**, from the game's rules (D = 4, T = 16, break-in b uniform in 8…15,
  the swap copy's period s uniform in 0…b−1, success = a signature that the exercise's verifier
  accepts for a period below b): keys erased 0 (needs an Ed25519 forgery); swap copy 1 (sign at s);
  kept seed 1 (regenerate any past leaf and its certificates); unbound certificate 1 (sign with leaf
  b's key and claim period b − 1). The control — sign for period b itself — makes a valid signature
  and never wins.
- **K. Sequential receiver** (added 31 Dec 2026, review KE1): State_0 = SHA-256("key-evolve receiver" ‖
  00000000) (the seeded source's first draw), the chain walked with node:crypto's HMAC; the receiver
  holds exactly that chain's State_i in period i and nothing else; in period 3 it refuses period 5's
  ciphertext as not yet begun (0 keys tried) and fails on period 1's after trying 8 − 3 = 5 keys; with
  a break-in at 3 it can open only note 3 of notes 0–3, and the thief opens notes 3–7.
- **L. Retirement** (added 31 Dec 2026, review KE3): D = 4, at period 15 the signer holds only `1111`
  and signs; retiring erases `1111`; at period 6 (leaf `0110`) retiring erases `0110`, `0111` and `1`
  (Bellare–Miner's rule by hand); a retired key refuses to sign, update and retire again; a backup of
  period 3's state, stepped to 5, signs a period-5 signature the verifier accepts (the rollback).

## MUTATIONS (each breaks the mechanism behind a verdict)

Planned before the build: the update keeps the leaf secret it should delete; expansion keeps the
parent secret; the update climbs to the wrong node; the verifier ignores the period's bit at one
level; the cert omits the label; the leaf message omits the period; the thief's derivation ignores
the stolen alive keys; FsGen evolves the state with the output branch; decryption skips the AAD; the
swap copy is not delivered; the kept-seed derivation is not the one the signer used; the unbound
verifier checks positions; the negative-claim text removed; a check inside the fixture switched off.
Added 31 Dec 2026 (review): the receiver never steps its state; the receiver opens a later period's
mail early; a retired key still signs; retiring keeps its secrets; a retired key still updates.
For the Challenge: the scorer accepts a period ≥ b; the scorer verifies under the wrong root; the
bound verifier ignores positions; the answer's chain length is not checked; snapshots appear in
exercises without one; the kept seed is missing; break-in drawn outside 8…15; the sign helper
limit unenforced; sticky failure forgotten; malformed answers accepted; secrets not from the game's
random source. The concrete patches are in `scripts/mutate.mjs` and
`mutations/check-student-challenge.mjs`.

---

## NEGATIVE CLAIM (§4.1d)

**"Forward security on this page protects only the periods before the break-in. A thief holding the
state from period i signs for period i and every later period, and those signatures pass every check
the verifier makes — the scheme has no way to tell them from the owner's until the public key is
revoked."**

Evidence fixture: Exhibit 05. The honest tree scheme, break-in at period 6 of 16; the thief signs a
message for period 11. Every enforced check is green (period in range, four chain links counted,
each certificate under its parent, the period's path followed, the leaf signature), verdict
`VALID — AND FORGED BY THE THIEF`, with the negative claim on screen. The same panel shows the
thief's attempt at period 5 refused, so the fixture is the limit of the mechanism, not its absence.

---

## CARD METADATA (for the catalog session)

Title: Key Evolve. Subtitle as above. Suggested categories: SIGNATURES, ENCRYPTION. Level:
intermediate. Chips: Ed25519, X25519, HMAC-SHA-256, AES-256-GCM, Forward Security. Accent #da81d1.

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
