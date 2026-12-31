"""Native mirror of the Key Evolve Challenge: break into a forward-secure signer, backdate a signature.

The page (src/challenge/key-game.ts, src/fs/tree.ts) and this kit build the same game from the same
34 random bytes: Bellare and Miner's binary certification tree of depth 4, every node an Ed25519 key,
grown and erased by their rules up to the break-in. This kit's Ed25519 is the RFC 8032 section 6
Python illustration (labkit/ed25519.py) and shares no code with the page. python/fixtures/cases.json
holds games the page played; the tests rebuild each view here and re-verify each answer.
"""

import copy
import hashlib
import secrets

from . import ed25519

DEPTH = 4
PERIODS = 16
GAME_BYTES = 34
SIGN_LIMIT = 64
MAX_MESSAGE = 1024

CERT = b"key-evolve/cert/v1\x00"
MSG = b"key-evolve/msg/v1\x00"
UNBOUND = b"key-evolve/cert-unbound/v1\x00"
SEED = b"key-evolve/kept-seed/v1\x00"
GAME_RNG = b"key-evolve game rng"

EXERCISES = {
    "erased": {"deployment": "honest", "swap": False},
    "swap-copy": {"deployment": "honest", "swap": True},
    "kept-seed": {"deployment": "kept-seed", "swap": False},
    "unbound": {"deployment": "unbound", "swap": False},
}

# The same refusal texts as the page (src/challenge/key-game.ts).
SIGN_MESSAGE = "sign takes two arguments: a 32-byte secret and a message, each as bytes or a hex string."
SIGN_LIMIT_MESSAGE = f"At most {SIGN_LIMIT} calls of sign in one game."
STEAL_MESSAGE = "steal takes no arguments."
RETURN_MESSAGE = 'Return {"period": int, "message": hex, "chain": [...], "signature": hex}, with the chain in the stolen state\'s format.'
FIRST_MESSAGE = "Break in first: call oracle.steal()."
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


def break_in_of(data):
    return 8 + (data[32] & 7)


def swap_period_of(data):
    return data[33] % break_in_of(data)


def game_random(seed):
    """The game's stand-in for the OS random source: draw i = SHA-256(label || seed || uint32be(i))."""
    buf = b""
    i = 0

    def take(n):
        nonlocal buf, i
        while len(buf) < n:
            buf += hashlib.sha256(GAME_RNG + seed + i.to_bytes(4, "big")).digest()
            i += 1
        out, buf = buf[:n], buf[n:]
        return out

    return take


def seed_secret(seed, w):
    return hashlib.sha256(SEED + seed + bytes([len(w)]) + w.encode()).digest()


def cert_bytes(w, left, right):
    return CERT + bytes([len(w)]) + w.encode() + left + right


def msg_bytes(period, message):
    return MSG + period.to_bytes(4, "big") + message


class Signer:
    """Bellare-Miner section 3.4: expand a node by certifying two fresh children, then erase its secret."""

    def __init__(self, deployment, rand):
        self.deployment = deployment
        self.rand = rand
        self.kept_seed = rand(32) if deployment == "kept-seed" else None
        self.period = 0
        self.alive = {"": self._secret("")}
        self.root = ed25519.secret_to_public(self.alive[""])
        self.chain = {}  # bound: level -> (left, right, cert); unbound: level -> (key, cert)
        self.pending = {}  # unbound: label -> (key, cert)
        w = ""
        while len(w) < DEPTH:
            self._expand(w)
            w += "0"

    def _secret(self, w):
        return seed_secret(self.kept_seed, w) if self.kept_seed is not None else self.rand(32)

    def _expand(self, w):
        sk = self.alive.pop(w)
        s0, s1 = self._secret(w + "0"), self._secret(w + "1")
        p0, p1 = ed25519.secret_to_public(s0), ed25519.secret_to_public(s1)
        if self.deployment == "unbound":
            self.chain[len(w)] = (p0, ed25519.sign(sk, UNBOUND + p0))
            self.pending[w + "1"] = (p1, ed25519.sign(sk, UNBOUND + p1))
        else:
            self.chain[len(w)] = (p0, p1, ed25519.sign(sk, cert_bytes(w, p0, p1)))
        self.alive[w + "0"] = s0
        self.alive[w + "1"] = s1

    def update(self):
        leaf = format(self.period, f"0{DEPTH}b")
        del self.alive[leaf]
        level = leaf.rindex("0")
        w = leaf[:level] + "1"
        self.chain = {k: v for k, v in self.chain.items() if k < level + (0 if self.deployment == "unbound" else 1)}
        if self.deployment == "unbound":
            self.chain[level] = self.pending.pop(w)
        while len(w) < DEPTH:
            self._expand(w)
            w += "0"
        self.period += 1

    def view(self):
        if self.deployment == "unbound":
            chain = [{"key": self.chain[l][0].hex(), "cert": self.chain[l][1].hex()} for l in range(DEPTH)]
        else:
            chain = [{"left": self.chain[l][0].hex(), "right": self.chain[l][1].hex(), "cert": self.chain[l][2].hex()} for l in range(DEPTH)]
        return {
            "period": self.period,
            "alive": {w: self.alive[w].hex() for w in sorted(self.alive)},
            "chain": chain,
            "pending": {w: {"key": k.hex(), "cert": c.hex()} for w, (k, c) in self.pending.items()},
            "keptSeed": self.kept_seed.hex() if self.kept_seed is not None else None,
        }


def verify_bound(root, period, message, chain, signature):
    leaf = format(period, f"0{DEPTH}b")
    parent = root
    for level, link in enumerate(chain):
        if not ed25519.verify(parent, cert_bytes(leaf[:level], link["left"], link["right"]), link["cert"]):
            return False
        parent = link["left"] if leaf[level] == "0" else link["right"]
    return ed25519.verify(parent, msg_bytes(period, message), signature)


def verify_unbound(root, period, message, chain, signature):
    parent = root
    for link in chain:
        if not ed25519.verify(parent, UNBOUND + link["key"], link["cert"]):
            return False
        parent = link["key"]
    return ed25519.verify(parent, msg_bytes(period, message), signature)


def _bytes(value, length=None):
    if isinstance(value, (bytes, bytearray)):
        b = bytes(value)
    elif isinstance(value, str) and len(value) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in value):
        b = bytes.fromhex(value)
    else:
        return None
    return b if length is None or len(b) == length else None


def parse_answer(raw, unbound):
    """The answer with every byte string decoded, or None when it is not exactly the documented shape."""
    if type(raw) is not dict or set(raw) != {"period", "message", "chain", "signature"}:
        return None
    period, chain = raw["period"], raw["chain"]
    message, signature = _bytes(raw["message"]), _bytes(raw["signature"], 64)
    if type(period) is not int or not 0 <= period < PERIODS:
        return None
    if message is None or len(message) > MAX_MESSAGE or signature is None or type(chain) is not list or len(chain) != DEPTH:
        return None
    fields = {"key": 32, "cert": 64} if unbound else {"left": 32, "right": 32, "cert": 64}
    links = []
    for link in chain:
        if type(link) is not dict or set(link) != set(fields):
            return None
        decoded = {k: _bytes(link[k], n) for k, n in fields.items()}
        if any(v is None for v in decoded.values()):
            return None
        links.append(decoded)
    return {"period": period, "message": message, "chain": links, "signature": signature}


def _argument(arguments):
    """The page's calling convention: no arguments arrive as [], one as itself, several as a list."""
    return arguments[0] if len(arguments) == 1 else list(arguments)


class KeyGame:
    """One game with a sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle with the methods steal
    and sign and nothing else, as the page does.
    """

    def __init__(self, exercise="erased", random_bytes=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        data = (random_bytes or secrets.token_bytes)(GAME_BYTES)
        if not isinstance(data, (bytes, bytearray)) or len(data) != GAME_BYTES:
            raise GameError("Random source returned an invalid byte string.")
        data = bytes(data)
        ex = EXERCISES[exercise]
        self._exercise = exercise
        self._deployment = ex["deployment"]
        self.break_in = break_in_of(data)
        swap_at = swap_period_of(data)
        signer = Signer(ex["deployment"], game_random(data[:32]))
        copy = None
        for i in range(self.break_in):
            if ex["swap"] and i == swap_at:
                copy = signer.view()
            signer.update()
        self._root = signer.root
        self._view = {
            "exercise": exercise,
            "depth": DEPTH,
            "periods": PERIODS,
            "breakIn": self.break_in,
            "publicKey": signer.root.hex(),
            "verifier": "unbound" if ex["deployment"] == "unbound" else "bound",
            "stolen": signer.view(),
            "swapCopy": copy,
        }
        self._stolen = False
        self.signs = 0
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    def steal(self, *arguments):
        """steal() -> dict: everything the signer held at the break-in."""
        self._check_open()
        argument = _argument(arguments)
        if argument != []:
            self._fail(GameError(STEAL_MESSAGE))
        self._stolen = True
        return copy.deepcopy(self._view)

    def sign(self, *arguments):
        """sign(secret, message) -> {"public", "signature"}: an Ed25519 helper."""
        self._check_open()
        argument = _argument(arguments)
        try:
            if type(argument) is not list or len(argument) != 2:
                raise GameError(SIGN_MESSAGE)
            secret, message = _bytes(argument[0], 32), _bytes(argument[1])
            if secret is None or message is None or len(message) > MAX_MESSAGE + 64:
                raise GameError(SIGN_MESSAGE)
            if self.signs >= SIGN_LIMIT:
                raise GameError(SIGN_LIMIT_MESSAGE)
            self.signs += 1
        except GameError as error:
            return self._fail(error)
        return {"public": ed25519.secret_to_public(secret).hex(), "signature": ed25519.sign(secret, message).hex()}

    def finish(self, answer):
        """Score once: True when the deployment's verifier accepts the answer for a period before the break-in."""
        self._check_open()
        if not self._stolen:
            self._fail(GameError(FIRST_MESSAGE))
        unbound = self._deployment == "unbound"
        a = parse_answer(answer, unbound)
        if a is None:
            self._fail(GameError(RETURN_MESSAGE))
        self._closed = True
        verify = verify_unbound if unbound else verify_bound
        return verify(self._root, a["period"], a["message"], a["chain"], a["signature"]) and a["period"] < self.break_in
