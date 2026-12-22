"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import math
import re
import subprocess
import sys
import unittest
from fractions import Fraction
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "which-signer.json").read_text(encoding="utf-8"))
JUDGED = FIXTURE["judged"]
FILES = {"leaky-signer": "leaky_signer.py", "repaired-signer": "repaired_signer.py"}


def fixed(bit=JUDGED["bit"]):
    return oracle.Trial(list(JUDGED["a"]), list(JUDGED["b"]), bit)


def program(folder, exercise, change=None):
    """Load a starter or solution, optionally with one text replaced (the control)."""
    text = (ROOT / folder / FILES[exercise]).read_text(encoding="utf-8")
    if change:
        changed = text
        for old, new in change:
            changed = changed.replace(old, new)
        assert changed != text, "the change did not apply"
        text = changed
    scope = {}
    exec(compile(text, FILES[exercise], "exec"), scope)
    return scope["adversary"]


def words(values):
    """A word source that hands out the given 32-bit words in order."""
    queue = list(values)
    return lambda: queue.pop(0)


class FixtureTests(unittest.TestCase):
    def test_the_rates_thresholds_and_bound_are_reproduced(self):
        self.assertEqual((oracle.POPULATION_SIZE, oracle.CALL_LIMIT), (FIXTURE["population_size"], FIXTURE["call_limit"]))
        self.assertEqual(oracle.LEAK_DELTA, FIXTURE["leak_delta"])
        self.assertEqual(oracle.RATE_1, FIXTURE["rate_1"])
        self.assertEqual(oracle.RATE_2, {"leaky-signer": FIXTURE["rate_2_leaky"], "repaired-signer": FIXTURE["rate_1"]})
        self.assertAlmostEqual(1 / oracle.RATE_1, FIXTURE["expected_iterations_ml_dsa_65"], places=12)
        for rate, threshold, effective in (
            (oracle.RATE_1, FIXTURE["threshold_1"], FIXTURE["effective_rate_1"]),
            (oracle.RATE_2["leaky-signer"], FIXTURE["threshold_2_leaky"], FIXTURE["effective_rate_2_leaky"]),
        ):
            self.assertEqual(math.ceil(Fraction(rate) * 2**32), threshold)
            self.assertEqual(Fraction(effective), Fraction(threshold, 2**32))
            # The word just below the threshold is accepted, the threshold itself is not.
            self.assertEqual(oracle.iterations(rate, words([threshold - 1])), 1)
            self.assertEqual(oracle.iterations(rate, words([threshold, threshold - 1])), 2)
        p1, p2 = Fraction(FIXTURE["effective_rate_1"]), Fraction(FIXTURE["effective_rate_2_leaky"])
        n = FIXTURE["population_size"]
        gap = n * (1 / p2 - 1 / p1)
        spread = n * ((1 - p1) / p1**2 + (1 - p2) / p2**2)
        self.assertEqual(float(1 - spread / (spread + gap * gap)), FIXTURE["cantelli_lower_bound"])

    def test_the_word_stream_gives_the_fixture_counts(self):
        for rate, counts in (
            (oracle.RATE_1, FIXTURE["counts_at_rate_1"]),
            (oracle.RATE_2["leaky-signer"], FIXTURE["counts_at_rate_2_leaky"]),
        ):
            self.assertEqual(oracle.population(rate, len(counts), words(FIXTURE["words"])), counts)


class GameTests(unittest.TestCase):
    def test_populations_returns_both_lists_and_both_rates(self):
        for exercise in oracle.EXERCISES:
            sent = oracle.Game(exercise, fixed()).populations()
            self.assertEqual(
                sent,
                {"a": JUDGED["a"], "b": JUDGED["b"], "rate_1": FIXTURE["rate_1"], "rate_2": oracle.RATE_2[exercise]},
            )
        names = [name for name in dir(oracle.Game("leaky-signer", fixed())) if not name.startswith("_")]
        self.assertEqual(names, ["finish", "populations"])

    def test_an_answer_wins_exactly_when_it_equals_the_hidden_bit(self):
        for exercise in oracle.EXERCISES:
            for bit in (0, 1):
                for guess in (0, 1, False, True):
                    result = oracle.Game(exercise, fixed(bit)).finish(guess)
                    self.assertEqual(result.won, guess == bit)
                    self.assertEqual(result.title, "Correct" if guess == bit else "Wrong population")
        for exercise, case in (("leaky-signer", JUDGED["leaky_correct"]), ("repaired-signer", JUDGED["repaired_wrong"])):
            result = oracle.Game(exercise, fixed()).finish(case["answer"])
            self.assertEqual((result.title, result.detail), (case["title"], case["detail"]))

    def test_signer_2_is_at_a_for_bit_0_and_at_b_for_bit_1(self):
        for exercise in oracle.EXERCISES:
            for bit in (0, 1):
                trial = oracle.draw_trial(exercise, bit)
                self.assertEqual(trial.bit, bit)
                signer_2 = trial.a if bit == 0 else trial.b
                signer_1 = trial.b if bit == 0 else trial.a
                self.assertEqual((len(signer_1), len(signer_2)), (1000, 1000))
                if exercise == "leaky-signer":
                    # Means 5.14 and 7.43, each with a spread of about 0.15 and 0.22.
                    self.assertLess(sum(signer_1) / 1000, 6.3)
                    self.assertGreater(sum(signer_2) / 1000, 6.3)

    def test_both_lists_are_drawn_before_the_coin_is_flipped(self):
        order = []
        with (
            mock.patch.object(oracle, "population", lambda rate: order.append(rate) or [1]),
            mock.patch.object(oracle.secrets, "randbelow", lambda _: order.append("coin") or 1),
        ):
            oracle.draw_trial("leaky-signer")
        self.assertEqual(order, [FIXTURE["rate_1"], FIXTURE["rate_2_leaky"], "coin"])

    def test_every_game_is_new_and_the_hidden_bit_takes_both_values(self):
        first, second = oracle.create_game("leaky-signer"), oracle.create_game("leaky-signer")
        self.assertNotEqual(first.populations()["a"], second.populations()["a"])
        # One value in all 60 games has a chance of 2 to the power -59.
        seen, original = set(), oracle.population
        oracle.population = lambda rate, size=1000, word=None: [1]
        try:
            for _ in range(60):
                seen.add(oracle.draw_trial("repaired-signer").bit)
        finally:
            oracle.population = original
        self.assertEqual(seen, {0, 1})

    def test_wrong_answers_arguments_and_a_second_call_stop_the_game(self):
        for wrong in (None, 2, -1, 0.0, 1.0, "0", b"\x00", [0]):
            with self.assertRaises(TypeError):
                oracle.Game("leaky-signer", fixed()).finish(wrong)
        for wrong in ((0,), (False,), ("a",), ([1],), ({},), (None, None), (b"",)):
            with self.assertRaisesRegex(TypeError, r"oracle\.populations\(\) with nothing between"):
                oracle.Game("leaky-signer", fixed()).populations(*wrong)
        for empty in ((), (None,), ([],), ((),)):
            self.assertEqual(oracle.Game("leaky-signer", fixed()).populations(*empty)["a"], JUDGED["a"])
        # The budget is checked first, as on the page: a second call is named, not its argument.
        for arguments in ((), ("a",)):
            game = oracle.Game("repaired-signer", fixed())
            game.populations()
            with self.assertRaisesRegex(RuntimeError, "allows 1 oracle call, and your program made call number 2"):
                game.populations(*arguments)

    def test_the_runner_ends_the_game_at_the_first_broken_rule(self):
        def greedy(oracle_):
            oracle_.populations()
            try:
                oracle_.populations()
            except RuntimeError:
                pass
            return 0

        greedy.__name__ = "adversary"
        with self.assertRaisesRegex(RuntimeError, "Over budget"):
            run_game.play(greedy, "leaky-signer")


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_fresh_leaky_games(self):
        attack = program("solutions", "leaky-signer")
        self.assertEqual(attack(oracle.Game("leaky-signer", fixed())), JUDGED["solution_answer"])
        # A loss has a chance below 1e-17 per game (Chernoff bound, see README.md).
        for _ in range(10):
            self.assertTrue(run_game.play(attack, "leaky-signer").won)

    def test_comparing_the_number_of_signatures_only_guesses(self):
        control = program(
            "solutions", "leaky-signer", (("total_a = sum(a)", "total_a = len(a)"), ("total_b = sum(b)", "total_b = len(b)"))
        )
        for bit in (0, 1):
            game = oracle.Game("leaky-signer", oracle.draw_trial("leaky-signer", bit))
            answer = control(game)
            self.assertEqual(answer, 1)
            self.assertEqual(game.finish(answer).won, bit == 1)

    def test_the_same_attack_learns_nothing_after_the_repair(self):
        attack = program("solutions", "repaired-signer")
        # 40 games: 8 to 32 wins except with probability below 1e-4.
        wins = sum(run_game.play(attack, "repaired-signer").won for _ in range(40))
        self.assertTrue(8 <= wins <= 32, wins)
        sent = oracle.create_game("repaired-signer").populations()
        self.assertEqual(sent["rate_1"], sent["rate_2"])

    def test_the_starters_always_answer_0(self):
        for exercise in oracle.EXERCISES:
            starter = program("starters", exercise)
            for bit in (0, 1):
                printed = io.StringIO()
                with contextlib.redirect_stdout(printed):
                    self.assertEqual(starter(oracle.Game(exercise, fixed(bit))), 0)
                self.assertIn("A starts with [3, 1, 2, 4] and B starts with [1, 1, 2, 1]", printed.getvalue())

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, exercise, line in (
            ("solutions", "leaky-signer", r"leaky-signer: 2/2 wins"),
            ("starters", "leaky-signer", r"leaky-signer: [012]/2 wins"),
            ("solutions", "repaired-signer", r"repaired-signer: [012]/2 wins"),
            ("starters", "repaired-signer", r"repaired-signer: [012]/2 wins"),
        ):
            path = ROOT / folder / FILES[exercise]
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(path), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertRegex(done.stdout, line)
            answers = set(re.findall(r"Your program answered (\d)", done.stdout))
            if folder == "starters":
                self.assertEqual(answers, {"0"})


if __name__ == "__main__":
    unittest.main()
