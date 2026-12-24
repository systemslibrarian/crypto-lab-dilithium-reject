# Dilithium Reject Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-dilithium-reject/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/leaky_signer.py` and read it. It prints the start of both populations.
2. Run it. It always answers 0, so it wins about half of the games.

   ```sh
   python3 run_game.py starters/leaky_signer.py
   ```

3. Change the program until it finds signer 2's population in (almost) every game.
4. Put the same attack into `starters/repaired_signer.py`. Predict the result before you run it.

On Windows, type `py` instead of `python3`.

## The two exercises

| File                 | Signer 2                                                          | A correct attack wins                                           |
| -------------------- | ----------------------------------------------------------------- | --------------------------------------------------------------- |
| `leaky_signer.py`    | the leaky signer: it accepts a candidate with probability 0.1346  | at least 98% of the games; in practice every game               |
| `repaired_signer.py` | the same signer after a repair: probability 0.1946, like signer 1 | half of the games on average, because the attack learns nothing |

Every game has two simulated signers, as in the broken scenario of Exhibit 6 on the page. Each
signer makes 1000 signatures. For every signature it tries candidates until it accepts one, and it
reports how many candidates it tried: 1, 2, 3 and so on. The 1000 numbers of one signer are called
its population. Signer 1 is faithful: it accepts a candidate with probability 1/5.14 = 0.1946, the
reference value for ML-DSA-65. Then a fair coin (the hidden bit) decides whether signer 2's
population is called A (bit 0) or B (bit 1).

Your program calls `oracle.populations()` once. The result is a dictionary with `a` and `b` (two
lists of 1000 whole numbers) and `rate_1` and `rate_2`, the acceptance probabilities of signer 1 and
signer 2. Return 0 if population A came from signer 2, or 1 if population B did. You win a game when
your answer equals the hidden bit. A second call, an argument to `populations()` or another answer
stops the run as an error.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## Why "at least 98%"

A signer with acceptance probability p needs 1/p candidates per signature on average. Over 1000
signatures the leaky signer needs about 2292 more candidates than signer 1, and the random spread
(standard deviation) of that difference is about 263. Cantelli's inequality turns these two numbers
into a safe lower bound: the larger total belongs to signer 2 in at least 98.7% of the games. A
sharper calculation (a Chernoff bound) puts the chance of a wrong answer below 1 in 10^17 per game.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the two simulated signers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need them for these exercises.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

Both signers are simulations. This game says nothing about the timing of a real ML-DSA
implementation, and a program that fails in the second exercise does not prove that a real signer
leaks nothing.
