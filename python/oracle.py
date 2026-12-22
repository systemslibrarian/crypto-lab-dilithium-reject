"""The Dilithium Reject game: which population of iteration counts came from signer 2?

Every game has two simulated signers. Each one makes 1000 signatures and reports how many
candidates it tried for every signature, up to and including the accepted one. Signer 1 is
faithful: it accepts a candidate with probability 1/5.14, the reference value for ML-DSA-65.
Signer 2 is the leaky signer of the page's Exhibit 6 (it accepts less often) in the first exercise,
and the same signer after a repair in the second. Then a fair coin (the hidden bit) decides whether
signer 2's population is called A (bit 0) or B (bit 1). Your program returns 0 for A or 1 for B.

Both signers are simulations, as in Exhibit 6. No real ML-DSA key or signature takes part.
This file is a separate Python version of the game on the page. It uses only the Python
standard library.
"""

import secrets
from collections import namedtuple

EXERCISES = ("leaky-signer", "repaired-signer")
POPULATION_SIZE = 1000
CALL_LIMIT = 1
LEAK_DELTA = 0.06
# Signer 1: the expected number of candidates per ML-DSA-65 signature is 5.14.
RATE_1 = 1 / 5.14
# Signer 2 in each exercise. The leaky signer accepts 0.06 less often (but never below 0.05).
RATE_2 = {"leaky-signer": max(0.05, RATE_1 - LEAK_DELTA), "repaired-signer": RATE_1}
SIGNER_2_NAME = {"leaky-signer": "the leaky signer", "repaired-signer": "the repaired signer"}
LETTER = ("A", "B")

Trial = namedtuple("Trial", "a b bit")
Result = namedtuple("Result", "won title detail")


def random_word():
    """One fresh random 32-bit word."""
    return secrets.randbits(32)


def iterations(rate, word=random_word):
    """Candidates until one is accepted. A candidate is accepted when word / 2**32 < rate."""
    count = 1
    while not word() / 2**32 < rate:
        count += 1
    return count


def population(rate, size=POPULATION_SIZE, word=random_word):
    """The iteration counts of `size` signatures by a signer with this acceptance probability."""
    return [iterations(rate, word) for _ in range(size)]


def draw_trial(exercise, bit=None):
    """Two fresh populations and a fresh hidden bit. Bit 0: A is signer 2's. Bit 1: B is."""
    signer_1 = population(RATE_1)
    signer_2 = population(RATE_2[exercise])
    if bit is None:  # The coin comes last, so neither list can depend on it.
        bit = secrets.randbelow(2)
    return Trial(signer_2, signer_1, bit) if bit == 0 else Trial(signer_1, signer_2, bit)


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, trial=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._trial = trial or draw_trial(exercise)
        self._calls = 0

    def populations(self, *arguments):
        """Both populations and both acceptance probabilities. You may call this once per game."""
        self._calls += 1
        if self._calls > CALL_LIMIT:
            raise RuntimeError(
                f"Over budget: this game allows {CALL_LIMIT} oracle call, "
                f"and your program made call number {self._calls} (oracle.populations). "
                "The game ends as an error, never a win."
            )
        argument = arguments[0] if len(arguments) == 1 else list(arguments)
        if not (argument is None or (isinstance(argument, (list, tuple)) and len(argument) == 0)):
            raise TypeError("Call oracle.populations() with nothing between the parentheses.")
        trial = self._trial
        return {"a": list(trial.a), "b": list(trial.b), "rate_1": RATE_1, "rate_2": RATE_2[self._exercise]}

    def finish(self, answer):
        if answer is None:
            raise TypeError("adversary(oracle) finished without returning anything. End it with return 0 or return 1.")
        # As on the page, True counts as 1 and False counts as 0.
        if not isinstance(answer, int) or answer not in (0, 1):
            raise TypeError(
                "adversary(oracle) must return the whole number 0 or 1: "
                "0 if population A came from signer 2, 1 if population B did."
            )
        guess, trial = int(answer), self._trial
        truth = (
            f"The hidden bit was {trial.bit}: population {LETTER[trial.bit]} came from signer 2, "
            f"{SIGNER_2_NAME[self._exercise]}."
        )
        totals = (
            f"Population A needed {sum(trial.a)} candidates in total, "
            f"and population B needed {sum(trial.b)}."
        )
        if guess == trial.bit:
            return Result(True, "Correct", f"{truth} Your program answered {guess}. {totals}")
        return Result(
            False,
            "Wrong population",
            f"{truth} Your program answered {guess}, which names population {LETTER[guess]}. {totals}",
        )


def create_game(exercise):
    return Game(exercise)
