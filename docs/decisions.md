# Decisions made during the build (2026-12-31)

Recorded here instead of stopping to ask; each can be revisited by the owner.

1. **Signature construction.** Bellare–Miner's binary certification tree (§3.4), not MMM's sum
   composition or a Merkle tree over one-time keys. It is the construction the roadmap suggested, it
   is in the cited paper exactly, every node does real Ed25519 work, and its forward security comes
   from erasure alone (fresh random keys, no derivation), which is the lab's lesson. Periods are
   numbered 0…T−1 (the paper numbers them 1…T); the page says so.
2. **Forward-secure encryption is the "trivial" scheme.** One X25519 key per period, all published,
   with the private keys from a forward-secure generator. Canetti–Halevi–Katz need binary tree
   encryption over a pairing-friendly group; there is no published test vector to check such an
   implementation against, and it would be a lab of its own. The page and README say it is not built
   and why the trivial scheme's public key grows with the number of periods.
3. **The generator** is the XMSS paper's FsGen (§4.2) with f = HMAC-SHA-256 keyed by the state:
   Out_i = HMAC(State_i, 0x01), State_{i+1} = HMAC(State_i, 0x00). It is Bellare–Yee's
   Construction 2.2 shape (one call gives an output and the next state).
4. **No overlap with neighbours.** The forward-secure MAC log stays in Envelope KMS, per-message
   forward secrecy in Ratchet Wire, one-time hash signatures in LMS Ledger and LMS/XMSS. This lab
   links to each.
5. **Three broken deployments**, each isolated, never the default and marked broken: a swap copy of
   an old state, a seed kept for recovery (the RFC 8391 §3.1.7 / §4.1.11 pattern), and certificates
   that do not name their position. The third is the only one a better verifier catches; the page
   says so, and shows the correct verifier refusing the same signature.
6. **Challenge oracle.** `oracle.sign(secret, message)` is a pure Ed25519 helper (the student could
   compute it; the kit's `labkit/ed25519.py` does), so the Python a student writes is about which
   secrets exist and what bytes to sign, not about curve arithmetic. Limited to 64 calls a game.
7. **Python kit independence.** The kit builds every game from the same 34 bytes with its own code
   and the RFC 8032 §6 Python illustration; the shared fixtures check that the kit shows the same
   view the page showed and reaches the same verdicts.
8. **Size budget.** The deferred Challenge chunk is 9.0 KiB gzip (the game, three Python programs
   that spell out the encodings, and the ten-paper reading data); its budget is 10 KiB, as in
   Byzantine Broadcast and Vault Recovery. Every other budget is the reference lab's.
9. **Accent** `#da81d1`, chosen as the candidate farthest in CIELAB from every accent in the hub
   corpus and the labs being built this week (see docs/brief.md, PRE-FLIGHT 4).
10. **Not done here:** the GitHub "About" line (the proxy refuses repository-settings writes) and the
    catalog card and port registration (the hub session's steps).
