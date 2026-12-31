# Challenge: backdate a forward-secure signature

The Challenge tab and the Python kit run the same game. A signer uses Bellare
and Miner's binary certification tree with an Ed25519 key at every node and 16
periods. You break in during a period b from 8 to 15 and take everything the
signer holds. Produce a signature that the deployment's verifier accepts for a
period before b.

## Game contract

- **One game.** The page draws 34 random bytes with one
  `crypto.getRandomValues` call, the kit with one `secrets.token_bytes` call.
  Bytes 0–31 seed the game's stand-in for the operating system's random source
  (draw i = SHA-256("key-evolve game rng" ‖ seed ‖ uint32be(i))), which makes
  every node key. The break-in is b = 8 + (byte 32 mod 8); the swap copy's
  period is s = byte 33 mod b.
- **Exercises.** `erased` (the honest tree), `swap-copy` (the honest tree, plus
  the whole state from period s found in swap), `kept-seed` (node secrets are
  SHA-256("key-evolve/kept-seed/v1" ‖ 0x00 ‖ seed ‖ byte(len w) ‖ w) and the
  seed is kept in the state) and `unbound` (each key certifies each child key
  alone, without its position, and the verifier walks the chain without the
  period's bits).
- **The oracle.** `oracle.steal()` (no arguments) returns `depth` (4),
  `periods` (16), `breakIn`, `publicKey` (the root's Ed25519 key), `verifier`
  (`"bound"` or `"unbound"`), `stolen` and `swapCopy` (a state, or null). A
  state has `period`, `alive` (node name → 32-byte secret, hex), `chain` (the
  current leaf's links: `{left, right, cert}`, or `{key, cert}` when unbound),
  `pending` (unbound only) and `keptSeed` (hex or null).
  `oracle.sign(secret, message)` is an Ed25519 helper returning
  `{public, signature}`; at most 64 calls per game.
- **Encodings.** A certificate signs "key-evolve/cert/v1" ‖ 0x00 ‖ byte(len w)
  ‖ ASCII(w) ‖ pk[w0] ‖ pk[w1]; a leaf signs "key-evolve/msg/v1" ‖ 0x00 ‖
  uint32be(period) ‖ message. Node names are bit strings; period t's leaf is t
  in four bits.
- **Answer.** `{"period", "message", "chain", "signature"}` with byte strings
  in hex (or bytes) and the chain in the stolen state's format. You win when
  the exercise's verifier accepts it and the period is below b.
- **Fail-closed.** A bad call, more than 64 signs, an answer before
  `steal()`, a malformed answer, an exception or a time-out (4 seconds per
  game) stops the batch, and the batch gives no success rate.

The page and the kit generate keys the same way from the same 34 bytes; the
kit's Ed25519 is the RFC 8032 §6 Python illustration, sharing no code with the
page. `python/fixtures/cases.json` records games the page played — the views
the programs saw, their answers and the outcomes — and the kit rebuilds each
view from the bytes and re-verifies each answer with its own code.

## Predictions derived before implementation

- `erased`: the stolen secrets are the current leaf and unexpanded right
  children, which cover only periods b and later. A past signature needs an
  Ed25519 forgery. Success 0.
- `swap-copy`: the swap copy's leaf and chain sign for period s < b, and the
  signature is genuinely the owner's. Success 1.
- `kept-seed`: the seed regenerates every node secret, so period 0's leaf and
  the owner's own certificates can be rebuilt byte for byte. Success 1.
- `unbound`: sign "period b − 1" with the stolen leaf and present its own
  chain; nothing ties the chain to a position. Success 1.
- **Worked program** (use the swap copy; else rebuild from the seed; else
  relabel the stolen leaf) reaches 0, 1, 1, 1. **Control** (sign for period b
  with the stolen leaf) makes a valid signature every time and reaches 0
  everywhere: the thief owns the present and future, and the game asks for
  the past.

The unit suite plays both programs through the real games; the Python suite
runs them through the separate-process runner.

## Negative controls and interpretation

- A broken rule ends the run and is never counted as a loss.
- A win in `swap-copy` or `kept-seed` is not a flaw any verifier can see: the
  signature really is the owner's key at work. Forward security is a property
  of erasure.
- The control is the lab's negative claim (exhibit 05): after a break-in the
  thief signs for the break-in period and every later one, and every check
  passes.
- These results concern this tree, depth 4, Ed25519 and the stated encodings.

## Further reading

- **The idea.** Anderson, “Two Remarks on Public Key Cryptology,” Cambridge technical report UCAM-CL-TR-549 (talks given in 1997). [doi:10.48456/tr-549](https://doi.org/10.48456/tr-549)
- **From any signature scheme.** Krawczyk, “Simple Forward-Secure Signatures from Any Signature Scheme,” ACM CCS 2000. [doi:10.1145/352600.352617](https://doi.org/10.1145/352600.352617)
- **Without a tree.** Itkis and Reyzin, “Forward-Secure Signatures with Optimal Signing and Verifying,” CRYPTO 2001. [doi:10.1007/3-540-44647-8_20](https://doi.org/10.1007/3-540-44647-8_20)
- **Composition.** Malkin, Micciancio and Miner, “Efficient Generic Forward-Secure Signatures with an Unbounded Number of Time Periods,” EUROCRYPT 2002. [doi:10.1007/3-540-46035-7_27](https://doi.org/10.1007/3-540-46035-7_27)
- **The signature at every node.** Josefsson and Liusvaara, “Edwards-Curve Digital Signature Algorithm (EdDSA),” RFC 8032. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032)
- **Forward-secure generators.** Bellare and Yee, “Forward-Security in Private-Key Cryptography,” CT-RSA 2003. [doi:10.1007/3-540-36563-X_1](https://doi.org/10.1007/3-540-36563-X_1)
- **The generator this page runs.** Buchmann, Dahmen and Hülsing, “XMSS — A Practical Forward Secure Signature Scheme Based on Minimal Security Assumptions,” PQCrypto 2011. [doi:10.1007/978-3-642-25405-5_8](https://doi.org/10.1007/978-3-642-25405-5_8)
- **Encryption, compressed.** Canetti, Halevi and Katz, “A Forward-Secure Public-Key Encryption Scheme,” EUROCRYPT 2003. [doi:10.1007/3-540-39200-9_16](https://doi.org/10.1007/3-540-39200-9_16)
- **A kept seed, specified.** Huelsing, Butin, Gazdag, Rijneveld and Mohaisen, “XMSS: eXtended Merkle Signature Scheme,” RFC 8391. [doi:10.17487/RFC8391](https://doi.org/10.17487/RFC8391)
- **The definition and the tree.** Bellare and Miner, “A Forward-Secure Digital Signature Scheme,” CRYPTO ’99. [doi:10.1007/3-540-48405-1_28](https://doi.org/10.1007/3-540-48405-1_28)
