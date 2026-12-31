# Key Evolve

**Forward-secure signatures · forward-secure encryption · Bellare–Miner tree · erasure**

Browser-based forward-secure signatures and encryption — a static Ed25519 key, Bellare–Miner's certification tree of Ed25519 keys and per-period X25519 keys from a forward-secure generator side by side, with a break-in at a period you choose, real forgeries and decryptions on both sides of it, and the backup copy that hands the past back.

## What It Is

A signing key usually lives for years. If a thief copies it, every signature it ever made becomes suspect, because the thief can sign anything and date it to the past. **Forward security** (Anderson, 1997; Bellare and Miner, CRYPTO 1999) splits the key's life into periods: the public key stays fixed, the secret key changes at the end of each period and the old one is erased. A thief who breaks in at period *i* can sign from period *i* on — but not for any earlier period.

This lab builds Bellare and Miner's **binary certification tree** (§3.4) from real Ed25519 keys (RFC 8032, `@noble/curves`): every node is a key that certifies its two children, the leaves sign messages, and a parent's secret is erased the moment its children are certified. For decryption it runs the simple forward-secure scheme that Bellare–Miner (§3.1) and Canetti–Halevi–Katz (§3.2) both describe first — one X25519 key per period, all published — with the private keys drawn from a **forward-secure generator** (Buchmann–Dahmen–Hülsing's FsGen, after Bellare–Yee, with HMAC-SHA-256), and X25519 + HKDF-SHA-256 + AES-256-GCM per message.

Every signature, verification and decryption is computed in the page. What is simulated: the thief, the operating system's swap file and the passage of time — a period is a label the signer advances, not a time anyone witnesses. Erasure is modelled by dropping secrets from the signer's and the receiver's state — JavaScript cannot guarantee bytes are wiped. The receiver is a sequential process that holds one generator state at a time. The X25519 + HKDF + AES-256-GCM composition is this lab's own, not interoperable HPKE (RFC 9180) and not a proof of chosen-ciphertext security. **Not production software — a teaching demo.**

## Exhibits

1. **The break-in timeline** — 16 periods, a break-in at the period you choose; a static Ed25519 key and the tree side by side; for every period the thief's real attempt and the real verifier's answer.
2. **Inside the key tree** — 8 periods drawn node by node (secret held, erased, not made yet); step the periods, sign, and watch an old signature stay valid after its key is erased. The last period still signs; then retire the key: its last secret is erased and every later signature or update is refused, while signatures it already made stay valid.
3. **Forward-secure decryption** — eight notes encrypted to eight period keys; a receiver that runs period by period, holding only its current state; a break-in; which notes the thief opens, that the receiver at the break-in cannot open the old ones either, and that nothing heals the future.
4. **When erasure fails** — a copy of an old state in swap, a seed kept "for recovery" (the RFC 8391 §3.1.7 pattern), and certificates that do not name their position: each lets the thief backdate a signature its verifier accepts; the correct deployment refuses.
5. **Past safe, future lost** — the negative claim: the thief's period-11 signature passes every check.
6. **Challenge** — `def forge(oracle) -> dict:` in Python: break in, then backdate a signature.

## When to Use It

- To see what forward security promises — the past after a break-in — and what it does not.
- To see how a tree of ordinary signature keys becomes a forward-secure key whose secret state is only logarithmic in the number of periods.
- To see why the whole guarantee rests on erasure: a backup, a swap file or a kept seed undoes it, and no verifier can tell.
- **Do NOT** read forward security as protecting the future: after a break-in the thief signs and decrypts in every later period until the key is revoked (exhibit 05).
- **Do NOT** read stateful hash-based signatures (XMSS, LMS) as forward secure by default: that depends on whether the stored secret can regenerate past one-time keys.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-key-evolve/

Choose a break-in period and see which periods the thief can sign for; step the key tree; break into the receiver; try the three broken deployments; and write a Python thief in the Challenge.

## What Can Go Wrong

- **Keys that were not really erased** — a swap file, a backup, a core dump, a VM snapshot — hand the past back. The signature that results is the owner's key at work, so no verifier can catch it (exhibit 04).
- **Keeping the seed** that generated every key, for crash recovery, makes the scheme no more forward secure than a static key (exhibit 04).
- **A verifier that does not bind the period** to the key's position lets a thief relabel today's key as yesterday's (exhibit 04).
- **The receiver loses old mail too**: forward-secure decryption keys are gone for everyone, so mail must be read in its period (exhibit 03).
- **The future is the thief's** until the key is revoked (exhibit 05) — and revocation is outside the scheme: it needs an authenticated cutoff from a source verifiers trust, and a new key. The deterministic generator cannot heal on its own.
- **A period is a label, not a time.** The verifier authenticates the period number, not when a signature was made; "the past is safe" assumes the signer advanced on schedule and the earlier secrets were gone before the break-in. Evidence of existence by a given time is a trusted timestamp's job — see [Timestamp Chain](https://systemslibrarian.github.io/crypto-lab-timestamp-chain/).
- **Restarts and backups roll the key back.** A persistent, forward-only period counter and an atomic state update are deployment requirements the page does not provide; a signer restored from an earlier state signs for earlier periods again (exhibits 02 and 04).
- **Substituted public keys.** Senders must obtain the per-period public keys authentically; forward security says nothing about keys an attacker swapped in.

## Real-World Usage

- Stateful hash-based signatures (XMSS, RFC 8391; LMS, RFC 8554) spend one-time keys as they go; Buchmann, Dahmen and Hülsing showed XMSS forward secure when its keys come from a forward-secure generator whose state replaces the seed. RFC 8391's described key generation stores the seed instead.
- Forward-secure logs and MACs (Bellare–Yee) protect audit trails after a break-in — see [Envelope KMS](https://systemslibrarian.github.io/crypto-lab-envelope-kms/).
- Messaging ratchets (Signal's Double Ratchet) give per-message forward secrecy — see [Ratchet Wire](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/).

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-key-evolve/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 39 tests in 5 files** — Ed25519 against RFC 8032 §7.1 (five vectors, including the 1023-byte message) and node:crypto; X25519 (RFC 7748), HMAC-SHA-256 (RFC 4231 cases 6–7), HKDF-SHA-256 (RFC 5869 A.1–A.2) and AES-256-GCM (GCM test case 16); the certification tree's root key, two certificates, held secrets and a period-5 signature against values a separate Python script computed; every period of a 16-period key; fail-closed verification with named checks; the thief against the honest tree, a swap copy, a kept seed and unbound certificates; the forward-secure generator and decryption; the sequential receiver's state boundary (one state per period, checked against node:crypto's HMAC chain) and its fail-closed refusals; the last period, retirement and its refusals, and a rollback from a backup; the Challenge game, its fail-closed paths and its shared fixtures; the reading list; the randomness source.
- **Native Python kit: 16 tests** — RFC 8032 vectors through the kit's own Ed25519; eight of the page's games rebuilt from the same bytes to the same views, calls, answers and verdicts; the erasure invariant; the worked program, control and starter; an oracle that offers `sign` and `steal` and nothing else in a separate process; caught misuse, answers sent as on the page, async programs, the 4-second limit and the `run_game.py` command. Passes on Python 3.13 and 3.14.
- **Claims suite (Playwright): 21 tests** — six displayed-claim tests that rebuild the encodings from the brief and re-verify every signature with node:crypto's Ed25519 (the timeline at two break-ins, naming the check where a relabelled path fails; the key tree's held secrets against Bellare–Miner's rule at every period; the last period's signature and retirement; every failure deployment), redo every decryption with node:crypto's HMAC, X25519, HKDF and AES-GCM and check the receiver held one state per period, and check the negative-claim fixture; the reading section; and fourteen Challenge tests (identity, exact runs 0/1/1/1, fail-closed paths, lifecycle, sharing, accessibility states).
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build; **runner pin and publish request: 8 tests**.
- **Mutation ledgers: 35 of 35 killed** — 21 in `scripts/mutate.mjs` (an update that keeps the leaf, an expansion that keeps the parent, a climb to the wrong node, a verifier that ignores the root's bit, certificates without the node's name, a leaf message without its period, a thief that ignores the stolen right children, a generator stepped with its output, decryption without the period in the AAD, the swap copy withheld, a wrong seed derivation, the unbound deployment's encoding, both §4.1d bites, a wrong static signature, a stale tree drawing, a receiver that never steps its state, a receiver that opens later mail early, and a retired key that still signs, keeps its secrets or still updates) and 14 in `mutations/check-student-challenge.mjs` (the scorer inverted, the break-in period counted as past, the wrong verifier, chain length and signature length unchecked, the swap copy everywhere, the seed withheld, the break-in range, the sign limit, steal arguments, sticky failure, an answer before steal, and two randomness sources). Evidence in `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light.
- **Size budget**: initial JS 29.4 kB of 35 kB gzip; every deferred chunk inside its cap.

## Outside review

The 31 December 2026 review findings (KE1–KE4), what was changed for each and why, are in [docs/review-2026-12-31.md](docs/review-2026-12-31.md).

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> Forward security on this page protects only the periods before the break-in. A thief holding the state from period i signs for period i and every later period, and those signatures pass every check the verifier makes — the scheme has no way to tell them from the owner's until the public key is revoked.

Evidence fixture (exhibit 05): the honest tree, a break-in at period 6 of 16, and a note the thief signs for period 11. Every check is enforced and passes — the period is in range, the chain has four links, each certificate verifies under its parent and the period's bits choose the path, and the leaf signature verifies — **VALID — AND FORGED BY THE THIEF**. The same panel shows the thief's period-5 attempt refused.

## Notes on the brief

This lab had no brief in the 2026-11-23 set; the brief in [docs/brief.md](docs/brief.md) was written before the build, with its acceptance values computed by a separate Python script. Decisions made along the way are in [docs/decisions.md](docs/decisions.md); the DOI checks are in [docs/doi-verification.json](docs/doi-verification.json).

## Performance

Everything runs on the main thread. A 16-period key is 31 Ed25519 key pairs and 15 certificates at most; the timeline exhibit makes two keys and 32 thief signatures with their verifications in a few tens of milliseconds. Decryption is eight X25519 agreements and eight AES-GCM operations.

## Non-goals

Canetti–Halevi–Katz binary tree encryption and any pairing-based HIBE; HPKE interoperability or a chosen-ciphertext security proof for the encryption composition; trusted time, persistent counters and atomic state storage; Bellare–Miner's main number-theoretic scheme; Itkis–Reyzin; Malkin–Micciancio–Miner composition; key-insulated and intrusion-resilient schemes; puncturable encryption; revocation; hash-based one-time signatures (see the LMS and XMSS labs); real erasure of memory.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **The idea.** Ross Anderson, “Two Remarks on Public Key Cryptology,” University of Cambridge Computer Laboratory Technical Report UCAM-CL-TR-549, 2002 (a record of talks given in 1997). [doi:10.48456/tr-549](https://doi.org/10.48456/tr-549). The break-in timeline: Where the idea starts: talks in 1997 proposing a signing key that is updated each epoch, with the old one destroyed, to prevent the retrospective forgery of messages signed with keys from earlier epochs. Forward-secure decryption: Records Adam Back’s 1996 suggestion that a decryption key be updated each epoch and the old one destroyed, so that a compromise does not expose traffic encrypted in earlier epochs.
- **The definition and the tree.** Mihir Bellare and Sara K. Miner, “A Forward-Secure Digital Signature Scheme,” CRYPTO ’99, Lecture Notes in Computer Science, Springer, 1999, pp. 431–448. [doi:10.1007/3-540-48405-1_28](https://doi.org/10.1007/3-540-48405-1_28). The break-in timeline: The definition this exhibit tests: the public key stays fixed, the secret key is updated at the start of each period and the previous one deleted, so exposing the current key does not let anyone forge signatures dated in the past. Inside the key tree: The binary certification tree of Section 3.4, built here as written: each key certifies its two children, a parent’s secret is deleted once its children are certified, and the secret key and signature grow with the logarithm of the number of periods. Section 3.1’s simple scheme, one key pair per period, is the starting point. When erasure fails: Notes that a signer could backdate its own signatures simply by not deleting previous keys: forward security assumes the erasure really happens. Past safe, future lost: Forward security separates documents dated before a key exposure from those dated after it, and promises nothing about the second kind. Challenge: The scheme every game runs: the certification tree with Ed25519 at every node, grown and erased by their rules up to the break-in.
- **From any signature scheme.** Hugo Krawczyk, “Simple Forward-Secure Signatures from Any Signature Scheme,” ACM CCS 2000, pp. 108–115. [doi:10.1145/352600.352617](https://doi.org/10.1145/352600.352617). Inside the key tree: Forward-secure signatures from any ordinary signature scheme, where only the signer’s non-secret memory grows with the number of periods: certify the period keys, then delete the key that certified them.
- **Without a tree.** Gene Itkis and Leonid Reyzin, “Forward-Secure Signatures with Optimal Signing and Verifying,” CRYPTO 2001, Lecture Notes in Computer Science, Springer, 2001, pp. 332–354. [doi:10.1007/3-540-44647-8_20](https://doi.org/10.1007/3-540-44647-8_20). Inside the key tree: A forward-secure scheme with no tree, whose signing and verifying cost about the same as ordinary Guillou–Quisquater signatures — described on this page, not built.
- **Composition.** Tal Malkin, Daniele Micciancio and Sara Miner, “Efficient Generic Forward-Secure Signatures with an Unbounded Number of Time Periods,” EUROCRYPT 2002, Lecture Notes in Computer Science, Springer, 2002, pp. 400–417. [doi:10.1007/3-540-46035-7_27](https://doi.org/10.1007/3-540-46035-7_27). Inside the key tree: Composes any signature schemes into forward-secure ones and removes the need to fix the number of periods in advance; the generic, tree-shaped descendant of the construction drawn here.
- **The signature at every node.** S. Josefsson and I. Liusvaara, “Edwards-Curve Digital Signature Algorithm (EdDSA),” RFC 8032, IRTF, January 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). Inside the key tree: Ed25519, the ordinary signature scheme at every node of the tree. Its Section 7.1 test vectors are the lab’s known-answer tests.
- **Forward-secure generators.** Mihir Bellare and Bennet Yee, “Forward-Security in Private-Key Cryptography,” CT-RSA 2003, Lecture Notes in Computer Science, Springer, 2003, pp. 1–18. [doi:10.1007/3-540-36563-X_1](https://doi.org/10.1007/3-540-36563-X_1). Forward-secure decryption: Forward-secure pseudorandom generators as the central primitive: each step yields an output block and a new state, and the old state is dropped. They also show that RC4’s state update is easily reversed, so RC4 is not forward secure.
- **The generator this page runs.** Johannes Buchmann, Erik Dahmen and Andreas Hülsing, “XMSS — A Practical Forward Secure Signature Scheme Based on Minimal Security Assumptions,” PQCrypto 2011, Lecture Notes in Computer Science, Springer, 2011, pp. 117–129. [doi:10.1007/978-3-642-25405-5_8](https://doi.org/10.1007/978-3-642-25405-5_8). Forward-secure decryption: Section 4.2 makes XMSS forward secure with the generator this exhibit runs, FsGen(State) = (f_State(0) ‖ f_State(1)), storing the current state instead of the seed. Here f is HMAC-SHA-256. When erasure fails: The forward-secure variant of XMSS keeps the generator’s current state in the secret key instead of the seed, which is exactly what the kept-seed deployment does not do.
- **Encryption, compressed.** Ran Canetti, Shai Halevi and Jonathan Katz, “A Forward-Secure Public-Key Encryption Scheme,” EUROCRYPT 2003, Lecture Notes in Computer Science, Springer, 2003, pp. 255–271. [doi:10.1007/3-540-39200-9_16](https://doi.org/10.1007/3-540-39200-9_16). Forward-secure decryption: The first non-trivial forward-secure public-key encryption, from binary tree encryption under the decisional bilinear Diffie–Hellman assumption, with every parameter growing at most logarithmically. Its Section 3.2 describes the trivial scheme with one key pair per period, which is the one this exhibit runs.
- **A kept seed, specified.** A. Huelsing, D. Butin, S. Gazdag, J. Rijneveld and A. Mohaisen, “XMSS: eXtended Merkle Signature Scheme,” RFC 8391, IRTF, May 2018. [doi:10.17487/RFC8391](https://doi.org/10.17487/RFC8391). When erasure fails: Sections 3.1.7 and 4.1.11 describe key generation in which one random seed is stored as the private key and every key is recomputed from it whenever needed — the pattern of the kept-seed deployment. Challenge: Where a kept seed comes from in practice: key generation that stores one seed and recomputes every key from it.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [LMS Ledger](https://systemslibrarian.github.io/crypto-lab-lms-ledger/)
- [LMS/XMSS](https://systemslibrarian.github.io/crypto-lab-lms-xmss/)
- [Ratchet Wire](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/)
- [Envelope KMS](https://systemslibrarian.github.io/crypto-lab-envelope-kms/)
- [Key Lifecycle](https://systemslibrarian.github.io/crypto-lab-key-lifecycle/)
- [Ed25519 Forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The final tab uses the shared Challenge component and self-hosted Pyodide. You broke into a signer at a period from 8 to 15; your Python `forge(oracle)` calls `oracle.steal()` for everything the signer held and `oracle.sign(secret, message)` (an Ed25519 helper) and returns `{"period", "message", "chain", "signature"}`. You win when the deployment's verifier accepts it for a period before the break-in.

- **Keys erased on schedule:** success 0 — it would take an Ed25519 forgery.
- **An old copy in swap:** sign at the copy's period — success 1.
- **The seed kept for recovery:** rebuild period 0's leaf and the owner's own certificates — success 1.
- **Certificates that do not name the position:** sign with the stolen leaf and claim the period before — success 1.

Download `key-evolve-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests (its Ed25519 is RFC 8032's own Python illustration). The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
