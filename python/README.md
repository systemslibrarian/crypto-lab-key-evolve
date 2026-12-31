# Key Evolve — Python kit

Break into a forward-secure signer and backdate a signature to before the break-in, in plain Python.

```bash
python run_game.py starters/forge.py --exercise erased
python run_game.py solutions/worked.py --exercise kept-seed --trials 20
python -m unittest discover -s tests -v
```

Your program defines `def forge(oracle) -> dict:`. It calls `oracle.steal()`
(no arguments) for everything the signer held at the break-in, and may call
`oracle.sign(secret, message)` — an Ed25519 helper returning
`{"public", "signature"}` — up to 64 times. It returns
`{"period", "message", "chain", "signature"}`. You win when the exercise's
verifier accepts that signature for a period before the break-in.

As on the page, your program runs in a separate Python process. It receives an
oracle with the methods `sign` and `steal` and nothing else. A bad call, too
many signs, a malformed answer, an exception or more than 4 seconds ends the
whole run.

## Exercises

- `erased`: the honest tree. Every key erased on schedule.
- `swap-copy`: the honest tree, plus a whole earlier state found in swap.
- `kept-seed`: node secrets derived from a seed that the signer keeps.
- `unbound`: certificates that vouch for a key but not its position.

## Files

- `labkit/game.py` — the game: Bellare and Miner's binary certification tree
  of depth 4, an Ed25519 key at every node, grown and erased up to the
  break-in, built from the same 34 random bytes in the same order as the page.
- `labkit/ed25519.py` — Ed25519 transcribed from RFC 8032 section 6; it shares
  no code with the page (which uses @noble/curves).
- `fixtures/cases.json` — eight games the page played, with every call the
  worked program and the control made; the tests rebuild each view here and
  re-check each verdict.
- `starters/forge.py` — signs for the break-in period: valid, never a win.
- `solutions/worked.py` — the swap copy, the kept seed, or a relabelled leaf:
  success 0, 1, 1, 1.
- `solutions/control.py` — signs for the break-in period: never a win.
