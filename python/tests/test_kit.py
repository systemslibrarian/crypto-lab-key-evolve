import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import ed25519  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.game import (  # noqa: E402
    CLOSED_MESSAGE,
    EXERCISES,
    FIRST_MESSAGE,
    GAME_BYTES,
    RETURN_MESSAGE,
    SIGN_LIMIT,
    SIGN_LIMIT_MESSAGE,
    SIGN_MESSAGE,
    STEAL_MESSAGE,
    GameError,
    KeyGame,
    Signer,
    break_in_of,
    swap_period_of,
)

WORKED = (ROOT / "solutions" / "worked.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "control.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "forge.py").read_text(encoding="utf-8")
GOOD = "def forge(oracle):\n    oracle.steal()\n    return {}\n"


def byte(seed):
    return lambda n: bytes((seed * 37 + i * 11) % 256 for i in range(n))


def play(source, exercise="erased", seed=0):
    return run_game.play(source, exercise, KeyGame(exercise, byte(seed)))


def load(source):
    namespace = {"__name__": "program"}
    exec(source, namespace)
    return namespace["forge"]


class Replay:
    """An oracle that replays the calls the page recorded, and checks each one is the same call."""

    def __init__(self, calls, case):
        self.calls = list(calls)
        self.case = case

    def _next(self, method, argument):
        call = self.calls.pop(0)
        self.case.assertEqual(call["method"], method)
        self.case.assertEqual(call["argument"], argument)
        return call["result"]

    def steal(self):
        return self._next("steal", [])

    def sign(self, secret, message):
        return self._next("sign", [secret, message])


class KitTests(unittest.TestCase):
    def test_rfc8032_vectors(self):
        # RFC 8032 section 7.1, TEST 1 and TEST 3, through the kit's own Ed25519.
        s1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        self.assertEqual(ed25519.secret_to_public(s1).hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        self.assertEqual(ed25519.sign(s1, b"").hex(), "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        s3 = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
        sig = ed25519.sign(s3, bytes.fromhex("af82"))
        self.assertEqual(sig.hex(), "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")
        self.assertFalse(ed25519.verify(ed25519.secret_to_public(s3), bytes.fromhex("af83"), sig))

    def test_shared_browser_python_fixtures(self):
        data = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))
        self.assertEqual(len(data["cases"]), 8)
        worked = load(WORKED)
        control = load(CONTROL)
        for case in data["cases"]:
            raw = bytes.fromhex(case["bytes"])
            # This kit's own game, from the page's bytes, shows exactly the view the page showed.
            game = KeyGame(case["exercise"], lambda n, b=raw: b)
            self.assertEqual(game.steal(), case["worked"]["calls"][0]["result"], case["exercise"])
            # The page's games, replayed through the Python programs: the same calls and answers.
            replay = Replay(case["worked"]["calls"], self)
            self.assertEqual(worked(replay), case["worked"]["answer"], case["exercise"])
            self.assertEqual(replay.calls, [])
            self.assertEqual(control(Replay(case["control"]["calls"], self)), case["control"]["answer"])
            # The page's verdicts, re-checked with this kit's verifier.
            self.assertEqual(game.finish(case["worked"]["answer"]), case["worked"]["won"], case["exercise"])
            again = KeyGame(case["exercise"], lambda n, b=raw: b)
            again.steal()
            self.assertFalse(again.finish(case["control"]["answer"]))
            self.assertFalse(case["control"]["won"])
        self.assertEqual([c["worked"]["won"] for c in data["cases"]], [False, False, True, True, True, True, True, True])

    def test_the_tree_erases_the_past(self):
        signer = Signer("honest", game_module.game_random(bytes(32)))
        for period in range(16):
            for w in signer.alive:
                self.assertGreaterEqual(int(w.ljust(4, "0"), 2), period)
            self.assertLessEqual(len(signer.alive), 5)
            if period < 15:
                signer.update()

    def test_worked_program_wins_exactly_as_predicted(self):
        expected = {"erased": False, "swap-copy": True, "kept-seed": True, "unbound": True}
        with run_game.Runner(WORKED) as runner:
            for exercise in EXERCISES:
                for seed in (1, 2):
                    self.assertEqual(runner.play(KeyGame(exercise, byte(seed)))[0], expected[exercise], exercise)
        with run_game.Runner(CONTROL) as runner:
            for exercise in EXERCISES:
                self.assertFalse(runner.play(KeyGame(exercise, byte(3)))[0], exercise)
        with run_game.Runner(STARTER) as runner:
            self.assertFalse(runner.play(KeyGame("unbound", byte(3)))[0])

    def test_break_in_and_swap_periods(self):
        for seed in range(1, 12):
            data = byte(seed)(GAME_BYTES)
            self.assertTrue(8 <= break_in_of(data) <= 15)
            self.assertTrue(0 <= swap_period_of(data) < break_in_of(data))
            view = KeyGame("swap-copy", byte(seed)).steal()
            self.assertEqual(view["swapCopy"]["period"], swap_period_of(data))
            self.assertEqual(view["stolen"]["period"], break_in_of(data))

    def test_arguments_limit_and_sticky_failure(self):
        for bad in ((), ("00",), ("zz", ""), ("00" * 31, ""), ("00" * 32, "x"), ("00" * 32, "00", "00"), (5,)):
            game = KeyGame("erased", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(SIGN_MESSAGE), msg=repr(bad)):
                game.sign(*bad)
            with self.assertRaisesRegex(GameError, re.escape(SIGN_MESSAGE)):
                game.steal()
        with self.assertRaisesRegex(GameError, STEAL_MESSAGE):
            KeyGame("erased", byte(1)).steal(1)
        limited = KeyGame("erased", byte(1))
        for _ in range(SIGN_LIMIT):
            limited.sign(bytes(32), b"")
        with self.assertRaisesRegex(GameError, SIGN_LIMIT_MESSAGE):
            limited.sign(bytes(32), b"")
        with self.assertRaisesRegex(GameError, re.escape(FIRST_MESSAGE)):
            KeyGame("erased", byte(1)).finish({})
        good = load(WORKED)(KeyGame("unbound", byte(1)))
        for answer in (None, 5, {}, dict(good, extra=1), dict(good, period=16), dict(good, period=1.0), dict(good, message="xyz"),
                       dict(good, signature="00"), dict(good, chain=good["chain"][1:]), dict(good, message="00" * 1025)):
            g = KeyGame("unbound", byte(1))
            g.steal()
            with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE), msg=repr(answer)[:80]):
                g.finish(answer)
        bound = load(WORKED)(KeyGame("erased", byte(1)))
        g = KeyGame("unbound", byte(1))
        g.steal()
        with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE)):
            g.finish(bound)
        done = KeyGame("unbound", byte(1))
        done.steal()
        done.finish(good)
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            done.steal()
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            KeyGame("xmss", byte(1))

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            KeyGame("erased")
        source.assert_called_once_with(GAME_BYTES)
        self.assertEqual(GAME_BYTES, 34)

    def test_oracle_offers_two_methods_and_nothing_else(self):
        probe = (
            "def forge(oracle):\n"
            "    assert dir(oracle) == ['sign', 'steal'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: sign, steal>', repr(oracle)\n"
            "    for name in ('_root', '_view', 'finish', '_closed', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    v = oracle.steal()\n"
            "    st = v['stolen']\n"
            "    return {'period': 0, 'message': '', 'chain': st['chain'], 'signature': '00' * 64}\n"
        )
        self.assertFalse(play(probe)[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ in ('KeyGame', 'Signer'):\n"
            "        return True\n"
            "    # The game's state: _view is a dict whose 'stolen' entry is a dict. (Python 3.14 keeps a dict of\n"
            "    # interned names, '_view' -> '_view', which a test on the keys alone mistakes for the game.)\n"
            "    v = value.get('_view') if type(value) is dict else None\n"
            "    return type(v) is dict and type(v.get('stolen')) is dict\n"
            "def forge(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    st = oracle.steal()['stolen']\n"
            "    return {'period': 0, 'message': '', 'chain': st['chain'], 'signature': '00' * 64}\n"
        )
        self.assertFalse(play(search)[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = KeyGame("erased", byte(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["forge"](game)
        self.assertIsNotNone(game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def forge(oracle):\n    return oracle._root\n", "The oracle has no method '_root'. This game offers: sign, steal."),
            ("def forge(oracle):\n    oracle.break_in = 0\n    return {}\n", "The oracle is read-only."),
            ("def forge(oracle):\n    return oracle.finish({})\n", "The oracle has no method 'finish'. This game offers: sign, steal."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        source = "def forge(oracle):\n    oracle.steal()\n    try:\n        oracle.sign('zz', '')\n    except Exception:\n        pass\n    return {}\n"
        game = KeyGame("erased", byte(1))
        with self.assertRaisesRegex(GameError, re.escape(SIGN_MESSAGE)):
            run_game.play(source, "erased", game)
        with self.assertRaises(GameError):
            game.finish({})

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("{}", RETURN_MESSAGE), ("[1]", RETURN_MESSAGE), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def forge(oracle):\n    oracle.steal()\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = (
            "async def forge(oracle):\n"
            "    v = await oracle.steal()\n"
            "    st = v['stolen']\n"
            "    leaf = format(st['period'], '04b')\n"
            "    t = v['breakIn'] - 1\n"
            "    msg = b'key-evolve/msg/v1\\x00' + t.to_bytes(4, 'big') + b'n'\n"
            "    s = await oracle.sign(st['alive'][leaf], msg)\n"
            "    return {'period': t, 'message': '6e', 'chain': st['chain'], 'signature': s['signature']}\n"
        )
        forgotten = "async def forge(oracle):\n    await oracle.steal()\n    oracle.sign('00' * 32, '')\n    return {}\n"
        self.assertTrue(run_game.play(awaited, "unbound", KeyGame("unbound", byte(2)))[0])
        with self.assertRaisesRegex(GameError, "Await every oracle call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def forge(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef forge(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef forge(oracle):\n    time.sleep(3)\n    return {}\n", "erased", KeyGame("erased", byte(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=240)

        done = command("solutions/worked.py", "--exercise", "kept-seed", "--trials", "3")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("kept-seed: 3/3 backdated signatures accepted", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def forge(oracle) -> dict:\n    return oracle._root\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "erased", "--trials", "3")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method '_root'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "forge.py"), "--trials", "2"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 2)


if __name__ == "__main__":
    unittest.main()
