# Claims and their evidence — Key Evolve

Every claim the page makes, how it is produced, the test that pins it, the source, and how far it can be read.

| Claim | Execution mode | Evidence (test name) | Source | Interpretation limit |
|---|---|---|---|---|
| Ed25519 matches RFC 8032 §7.1 (five vectors, including the 1023-byte message) and rejects flipped bits and malformed lengths | computed (@noble/curves) | unit `the five RFC 8032 Ed25519 vectors…`, `rejects a flipped bit…`; Python `test_rfc8032_vectors` | RFC 8032 | — |
| X25519, HMAC-SHA-256, HKDF-SHA-256 and AES-256-GCM match RFC 7748 §6.1, RFC 4231 cases 6–7, RFC 5869 A.1–A.2 and GCM test case 16 | computed | unit `X25519, RFC 7748…`, `HMAC-SHA-256, RFC 4231…`, `HKDF-SHA-256, RFC 5869…`, `AES-256-GCM through WebCrypto…` | the RFCs; McGrew and Viega | — |
| The certification tree: the root key, the root certificate, the secrets held after five updates and the period-5 signature equal values a separate Python script computed | computed | unit `F:`, `G:`, `H:` | Bellare and Miner 1999 §3.4 | Test randomness, not real randomness |
| In every period the signer holds only the leaf and unexpanded right children, all covering the present or future; every signature verifies, also under node:crypto | computed | unit `every signature over 16 periods verifies…`; claims `the key tree: the held secrets follow Bellare–Miner's rule…` | Bellare and Miner 1999 §3.4 | Erasure modelled as dropping references |
| The timeline: a static key is forged in every period; the tree only from the break-in on, and the page names the check where a relabelled path fails | computed | unit `honest tree, break-in at 6 of 16…`; claims `the timeline: every signature re-verified with node:crypto…` | Anderson 1997; Bellare and Miner 1999 | One thief, one break-in |
| Forward-secure decryption: the generator's outputs and public keys match a separate Python script; a thief with State_b opens periods b–7 and none before; node:crypto redoes every decryption | computed | unit `I: FsGen…`, `a break-in at period 3…`; claims `forward-secure decryption: node:crypto walks the stolen state forward…` | Buchmann, Dahmen and Hülsing 2011 §4.2; Bellare and Yee 2003; Canetti, Halevi and Katz 2003 §3.2 | The trivial linear-size scheme, not CHK |
| When erasure fails: a swap copy and a kept seed give genuine past signatures any verifier accepts; unbound certificates give a relabelled signature only the broken verifier accepts; the honest tree refuses | computed | unit `a swap copy from period 2…`, `the kept seed rebuilds…`, `unbound certificates…`; claims `when erasure fails: each deployment re-verified with node:crypto…` | Bellare and Miner 1999; RFC 8391 §3.1.7, §4.1.11 | Swap file simulated |
| Challenge: the worked program wins 0, 1, 1, 1; the control signs validly for the break-in period and never wins; the kit rebuilds eight of the page's games to the same views and verdicts | computed | unit `the worked program wins exactly as predicted…`, fixtures; Python `test_shared_browser_python_fixtures`, `test_worked_program_wins_exactly_as_predicted`; claims `the worked Python program wins exactly as predicted — 0, 1, 1, 1…` | Bellare and Miner 1999; RFC 8391 | Depth 4, break-in 8–15 |
| Negative claim | computed | claims `the negative claim: the thief's period-11 signature passes every check…` | Bellare and Miner 1999 | See below |

## Negative claim

> Forward security on this page protects only the periods before the break-in. A thief holding the state from period i signs for period i and every later period, and those signatures pass every check the verifier makes — the scheme has no way to tell them from the owner's until the public key is revoked.

Fixture: exhibit 05. The honest tree, break-in at period 6 of 16; the thief signs a note for period 11 by expanding the stolen right child `1` with keys of its own. Period 11 is in range ✓, the chain has four links ✓, the root certifies `0`/`1` and the path goes right ✓, node `1` certifies its children and the path goes left ✓, node `10` ✓, node `101` ✓, the leaf signed (period 11, the note) ✓ — **VALID — AND FORGED BY THE THIEF**. The claims suite re-verifies the signature with node:crypto from the published data, and checks that the thief's period-5 attempt is refused.

No change to the signature scheme could stop this: the thief's certificate chain is exactly what the owner would have made. The defence sits outside it — notice the break-in, revoke the key or publish the last honest period, and issue a new key.

## Mutations

`scripts/mutate.mjs`: 16 of 16 killed (`mutations/observed.json`). `mutations/check-student-challenge.mjs`: 14 of 14 killed (`docs/evidence/student-challenge-mutations.json`).
