# crypto-lab-dilithium-reject

[![CI](https://github.com/systemslibrarian/crypto-lab-dilithium-reject/actions/workflows/ci.yml/badge.svg)](https://github.com/systemslibrarian/crypto-lab-dilithium-reject/actions/workflows/ci.yml)

## What It Is

This project visualizes the signing rejection loop used by ML-DSA (FIPS 204, August 2024). It walks through what happens iteration by iteration: a candidate is drawn, four norm-bound checks are applied, and either the candidate is accepted or one specific check fails and the loop retries.

The demo targets ML-DSA-65 (NIST level 3) by default and uses strict TypeScript with a browser-only stack (Vite + vanilla CSS, no backend).

All signing runs in a **Web Worker** so the UI stays smooth.

A **Python Challenge** at the end of the page turns the broken scenario of Exhibit 6 into an exercise: students write a program that finds the leaky signer's population of iteration counts, measure how often it is right, and then run the same program against the repaired signer (see [Challenge](#challenge-find-the-leaky-signers-population)).

Highlights — **real instrumented cryptography** (see [how it works](#how-this-demo-works-important)):

- **The actual FIPS 204 signing loop, instrumented.** `src/real-sign.ts` vendors [`@noble/post-quantum`](https://www.npmjs.com/package/@noble/post-quantum)'s ML-DSA signing internals with one change: a per-iteration probe. The test suite asserts the probed loop produces **byte-identical signatures** to the untouched library for all three parameter sets.
- **Streamed iteration feed** revealing each real candidate one-by-one: the real κ counter, the real commitment hash c̃, and four labelled PASS/FAIL checks (`‖z‖∞`, `‖r₀‖∞`, `‖c·t₀‖∞`, `wt(h)`) whose values are computed from the live `y + c·s₁` arithmetic — plus a **step-through mode**
- **SVG histogram of real iteration counts** with a geometric-PMF overlay whose `p̂` is **measured from the batch** (published estimates shown for reference), a `mean = 1/p̂` marker, worst-case tail stats, and a **rejection-reason breakdown measured from real rejections**. **Click any bar** to hunt for a real trace of exactly that length
- **KS comparison on real data**: two freshly generated keys each sign hundreds of real signatures; their iteration-count CDFs overlay and the maximum gap is marked. Failing to detect a difference in these samples does not prove key-independent acceptance or side-channel safety.
- **A positive control**: switch Exhibit 6 to the _broken (hypothetical)_ scenario and a simulated implementation whose acceptance depends on the secret key sneaks into one population. Guess which — then watch the KS test catch it
- **Exhibit 3 measures real signing times**: thousands of actual `ml_dsa65.sign` calls timed with `performance.now()`, plotting the genuine right-skewed wall-clock distribution (with an honest caveat about timer resolution)
- **Tamper test**: flip one bit of a produced signature and watch real `ml_dsa65.verify` reject it
- **Reproducible (seeded) mode** that derives both the keypair and the signing randomness from a seed, so the **exact real trace and signature replay** — and can be shared as a URL

Learning aids:

- **Guided tour** (`▶ Start guided tour`) that walks the exhibits with narrative and self-check quiz questions
- **Shareable links** encoding preset, seed, message, and exploratory settings (`?preset=…&seed=…`)
- **Chart exports**: SVG/PNG for slides, CSV of iteration counts and timing data
- An **exploratory `p` slider** (clearly labelled as simulation) to drag the acceptance probability and watch the geometric curve move, plus a **compare-presets overlay** of the three parameter sets' theoretical curves

Plus: comparison table across Ed25519/ECDSA/ML-DSA/SLH-DSA/FALCON/LMS, an exhibit explaining why each check exists in FIPS 204, a symbols glossary with further-reading links, a dark theme (AA/AAA contrast), keyboard + screen-reader support (verified by an axe-core test), and `prefers-reduced-motion` handling.

## When to Use It

Use this demo when you need to:

- teach why ML-DSA signing time is variable by design
- explain Fiat-Shamir with Aborts in lattice signatures
- show that rejection is a security feature, not an implementation bug
- discuss timing side-channel risk tradeoffs in post-quantum signatures
- compare ML-DSA timing behavior with other signature families

Do not use this project as production signing code. For production, use maintained, hardened libraries and platform-specific side-channel countermeasures.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-dilithium-reject](https://systemslibrarian.github.io/crypto-lab-dilithium-reject/)**

The page streams the real ML-DSA signing rejection loop iteration by iteration, plots a histogram of real iterations-until-acceptance against the geometric distribution at the measured p̂, breaks down real rejection reasons, and runs a KS distinguishability test on real per-key populations (with a hypothetical leaky-signer scenario as the positive control). Exhibit 3 times thousands of real `ml_dsa65.sign` calls and a tamper test flips a bit so real `ml_dsa65.verify` rejects it.

![ML-DSA Rejection Sampling Explorer — dark theme, showing the per-check iteration trace and the histogram of iterations until acceptance with a theoretical geometric overlay](docs/screenshot.png)

<details>
<summary>Light theme</summary>

![Light theme: same layout, light palette](docs/screenshot-light.png)

</details>

## What Can Go Wrong

- Variable signing time can become a side-channel if deployment hardening is weak.
- Worst-case retries matter operationally; FIPS 204 permits bounded loops with failure return.
- Rejection-loop timing is not the only leak source; arithmetic and memory access patterns also matter.
- Deterministic mode has reproducibility benefits but different timing-privacy tradeoffs.
- Different ML-DSA parameter sets shift acceptance distributions; the histogram preset selector illustrates this.

## Real-World Usage

Fiat-Shamir with Aborts was introduced by Vadim Lyubashevsky (ASIACRYPT 2009) and is the core idea behind practical lattice signatures like CRYSTALS-Dilithium and standardized ML-DSA.

NIST selected Dilithium in 2022, then published FIPS 204 in 2024. The standardized ML-DSA design keeps rejection as a deliberate mechanism to preserve signature security, while implementations must manage the operational and side-channel consequences of variable-time signing loops.

## Challenge: find the leaky signer's population

The Challenge panel after Exhibit 7 lets a student write the attacker in Python, in the page, and measure it over fresh games. It is a **Distinguish** exercise at the **Advanced** level, on the lab's own toy positive control: both signers are the simulated signers of Exhibit 6's broken scenario (`src/simulated-signer.ts`, the code the worker runs), never real ML-DSA keys or signatures.

- **What the program receives.** `def adversary(oracle) -> int` calls `oracle.populations()` once. It returns `a` and `b`, two lists of 1000 iteration counts (how many candidates each signature needed), and `rate_1` and `rate_2`, the acceptance probabilities of signer 1 (faithful, 1/5.14 ≈ 0.1946, the ML-DSA-65 reference value) and signer 2.
- **The two exercises.** In _The leaky signer_, signer 2 accepts with probability 0.1346 (0.06 lower). In _The repaired signer_, signer 2 accepts as often as signer 1.
- **What it must return, and the win rule.** A fair hidden bit decides whether signer 2's list is A (bit 0) or B (bit 1). The program returns 0 or 1 and wins when its answer equals the bit. An argument to `populations()`, a second call, another answer, an exception or a timeout ends the run as an error, never as a win or a loss. The panel reports success, the signed advantage 2·success − 1 and a Wilson interval.
- **Predicted results.** The worked attack compares the two totals; the likelihood ratio between the two cases depends on the lists only through the difference of the totals, so no test of these numbers does better. In the leaky exercise the totals differ by about 2292 with a standard deviation of about 263, so Cantelli's inequality gives a success of at least 98.7%; a Chernoff bound puts a loss below 10⁻¹⁷ per game, so every game is won in practice. In the repaired exercise both lists have the same distribution, so every program wins half of the games on average. The starter (always 0) and the control (the worked attack comparing the number of signatures instead of the totals) also win half.
- **The Python kit.** The page links `dilithium-reject-python-kit.zip`, built from `python/`: starters, worked solutions, `run_game.py`, an independent standard-library version of the game in `oracle.py`, and its tests. `python/fixtures/which-signer.json` (rates, exact acceptance thresholds of the 32-bit sampler, a word stream with its expected counts, judged texts) was computed with Python `fractions` and `hashlib`, and both the TypeScript tests and the kit tests reproduce it.

The result describes a program against these two simulations. It says nothing about the timing of a real ML-DSA implementation, and a failed attack in the repaired exercise does not prove that a real signer leaks nothing.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-dilithium-reject
cd crypto-lab-dilithium-reject
npm install
npm run dev
```

## How This Demo Works (Important)

**Exhibits 1–3 and the KS faithful scenario are real.** The core of the demo is `src/real-sign.ts`: [`@noble/post-quantum`](https://www.npmjs.com/package/@noble/post-quantum)'s ML-DSA signing internals (MIT), vendored with a per-iteration `onIteration` probe. Nothing that decides acceptance is changed — same SHAKE XOF streams, same NTT arithmetic, same coders, same check order — so the instrumented loop produces **byte-identical signatures** to the untouched library. That claim is enforced in CI: `src/real-sign.test.ts` signs with fixed entropy through both paths and compares the bytes, for ML-DSA-44, -65, and -87.

What that buys, concretely:

- **Exhibit 1's cards are real.** Each iteration record carries the real κ, the real c̃ commitment-hash prefix, and `‖z‖∞`, `‖r₀‖∞`, `‖c·t₀‖∞`, `wt(h)` computed from the live polynomials. One nuance: the production loop short-circuits at the first failing check; in the feed's detail mode the remaining checks are still evaluated (on the same real polynomials) so every card can show all four values. The reported rejection reason always follows the algorithm's own evaluation order.
- **Exhibit 2's histogram is real.** Batches run the instrumented loop (in its fast mode, which short-circuits exactly like production) and record how many candidates each real signature needed. The acceptance probability `p̂` in the stats is measured from the batch — the corrected reference probabilities (≈0.229 / ≈0.195 / ≈0.256 for ML-DSA-44/65/87, reciprocals of the rounded expected 4.36 / 5.14 / 3.91 iterations) are shown only for comparison. The rejection-reason breakdown counts real rejections; measured on real data, z and r₀ split the rejections roughly evenly while c·t₀ and the hint check almost never fire. (Making the loop real caught the demo's own earlier calibration being wrong — the previous "published" values overstated acceptance.)
- **Clicking a histogram bar hunts for a real trace** of exactly that length (searching by entropy, then replaying the match in detail mode). If the search budget runs out — long traces are geometrically rare — the demo falls back to an _explicitly labelled_ illustrative simulation.
- **Exhibit 6's faithful scenario is real**: two freshly generated keypairs each produce hundreds of real signatures, and the KS test compares their iteration-count distributions.
- **Seeded mode replays real traces.** The seed derives the ML-DSA keypair seed and the 32-byte signing entropy (FIPS 204 `rnd`), so the same unsigned 32-bit seed and the same message — including an empty message restored from a shared link — reproduce the same real trace and the same signature bytes. Share links support messages of up to 200 UTF-16 code units. Longer messages can still be signed locally. The seeded entropy is intentionally non-cryptographic; that is the reproducibility feature, never a production pattern.

**Reference update (16 October 2026):** [Kwiatkowski, ePrint 2026/2456](https://eprint.iacr.org/2026/2456), received 12 October and approved 14 October 2026, is a preprint accounting for all four rejection conditions. The older FIPS 204 Table 1 values (4.25 / 5.1 / 3.85) omitted two checks from the estimate. [NIST's FIPS 204 page](https://csrc.nist.gov/pubs/fips/204/final) labels its errata as _potential updates_ for a future revision; this is not a new final FIPS edition or a security break. Exploratory simulations use the corrected reference probabilities, while their rejection-reason mix remains illustrative. Finite real batches fluctuate and are never forced to match these estimates.

Two features are simulations, and say so in the UI:

- **The exploratory `p` slider** replaces the real batch with a calibrated coin-flip simulation so you can drag the acceptance probability freely. Its calibration is asserted by `src/instrumented-sign.test.ts` (±15% of `1/p`).
- **The broken (leaky) scenario in Exhibit 6** injects a _hypothetical_ implementation whose acceptance probability depends on the secret key — the defect the real scheme is designed not to have. It exists as a positive control: the KS test should (and does) catch it, which is what makes the null result on real data meaningful.

`src/mldsa-primitives.ts` remains a small didactic library (`infinityNorm`, `highBits`/`lowBits`, SampleInBall variant, seedable RNG) backing the per-check explanation exhibit and the simulation modes.

## Build & Scripts

```bash
npm install
npm run dev          # local dev server with hot reload
npm run build        # type-check + production build to ./dist
npm run preview      # serve the built bundle
npm test             # Python kit tests, then unit tests (vitest)
npm run test:a11y    # Playwright: accessibility gate, claims and the Challenge (builds first)
npm run test:challenge-mutations  # deliberate mistakes in the Challenge's game must each fail a test
npm run lint         # eslint (typescript-eslint)
npm run format       # prettier --check
```

Requires Node 22+. The build is a static bundle; the GitHub Pages workflow (`.github/workflows/deploy.yml`) publishes `./dist` to `gh-pages` on each push to `main`, and `.github/workflows/ci.yml` lints, checks formatting, type-checks, builds, and tests every pull request.

## Testing

```bash
npm test
```

- `src/real-sign.test.ts` — **the correctness gate**: the instrumented loop must produce byte-identical signatures to untouched noble for all three parameter sets and several entropies; detail and fast modes must agree; iteration records must be internally consistent (stated reason's check actually fails, accepted record passes all four); measured acceptance lands in a sane band; the deterministic variant reproduces traces exactly.
- `src/distributions.test.ts` — the pure math behind the charts (geometric PMF/CDF/mean, histogram bucketing, continuous binning, empirical CDF, quantiles, KS max-gap).
- `src/instrumented-sign.test.ts` — **simulation calibration gate** for the exploratory mode: fails the build if mean iterations drift more than ±15% from `1/acceptance`, plus the rejection-reason mix, exact-length traces, and that the returned signature verifies under real noble ML-DSA-65.
- `src/timing-analysis.test.ts` — the KS distinguishability verdict, including the **leaky-signer positive control**: the demo's leak parameters must be detectable and two faithful populations must not be.
- `src/url-state.test.ts` — the shareable-link codec round-trips and rejects malformed input.
- `src/chart-export.test.ts` — CSV quoting and standalone-SVG serialization.
- `src/mldsa-primitives.test.ts` — `infinityNorm`, `highBits`/`lowBits` round-trip, `SampleInBall`, `expandMask` ranges, `hintWeight`, and the seedable RNG (same seed ⇒ identical trace).
- `src/real-timing.test.ts` — the real `ml_dsa65.sign` timing harness returns one non-negative duration per signature.
- `src/challenge/which-signer.test.ts` — the Challenge game: the fixture's rates, thresholds and word stream through the lab's own sampler, where signer 2's population goes for each hidden bit, the order of the draws and the coin, the rates of both exercises, the win condition, every error and message, the post-game record, and that each exercise on the page plays its own game and shows the right numbers.
- `python/tests/test_kit.py` — the take-home kit reproduces the same fixture, plays the same games and runs `run_game.py` as a command.
- `src/app.dom.test.ts` — renders the whole app in jsdom and asserts there are **no serious/critical accessibility violations** (axe-core), that every primary control is wired, and that the guided tour starts, advances, and exits.

## Build & Verify

```bash
npm ci
npm run lint && npm run format
npm test                          # 14 Python kit tests, then 102 Vitest tests in 10 files
npm run build
npm run test:a11y                 # 33 Playwright tests: 2 accessibility gate runs, 17 claims, 14 Challenge
npm run test:challenge-mutations  # 49 deliberate mistakes in the Challenge's game, each caught by its named test
```

The publishing workflow runs every line above except the mutation check. `npm run test:a11y` runs every spec in `e2e/`, including `e2e/challenge.spec.ts`. The mutation check writes `mutation-evidence-challenge.json`.

## License

MIT — see [LICENSE](LICENSE).

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original Fiat-Shamir with aborts paper.** Vadim Lyubashevsky. Fiat-Shamir with Aborts: Applications to Lattice and Factoring-Based Signatures. Advances in Cryptology (ASIACRYPT), 2009. [doi:10.1007/978-3-642-10366-7_35](https://doi.org/10.1007/978-3-642-10366-7_35). Introduces Fiat-Shamir with aborts for lattice-based and factoring-based signatures, the abort-and-retry signing that ML-DSA's rejection loop comes from: the loop of Exhibits 1 and 2 and the checks of Exhibit 4.
- **ML-DSA specification.** National Institute of Standards and Technology (US). Module-lattice-based digital signature standard. 2024. [doi:10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204). The defining standard for the signing procedure shown in this lab.
- **Key recovery from leaky lattice signatures.** Phong Q. Nguyen and Oded Regev. Learning a Parallelepiped: Cryptanalysis of GGH and NTRU Signatures. Advances in Cryptology (EUROCRYPT), 2006. [doi:10.1007/11761679_17](https://doi.org/10.1007/11761679_17). Recovers the secret key of the GGH and NTRU signature schemes by learning a hidden parallelepiped from their signatures, a classic case of signatures that leak the key; Exhibit 4's z check keeps ML-DSA signatures independent of s₁ so that they do not leak in this way.
- **Timing attacks on public-key implementations.** Paul C. Kocher. Timing Attacks on Implementations of Diffie-Hellman, RSA, DSS, and Other Systems. Advances in Cryptology (CRYPTO), 1996. [doi:10.1007/3-540-68697-5_9](https://doi.org/10.1007/3-540-68697-5_9). The timing attacks on Diffie-Hellman, RSA and DSS implementations that this lab's timing questions start from: Exhibit 3 measures real signing times, and Exhibit 6 and the Challenge test whether the number of iterations, and with it the signing time, depends on the key.
- **Side-channel key recovery from rejected signatures.** Yuanyuan Zhou, Weijia Wang, Yiteng Sun and Yu Yu. Rejected Signatures’ Challenges Pose New Challenges: Key Recovery of CRYSTALS-Dilithium via Side-Channel Attacks. IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES), 2025(4), 2025. [doi:10.46586/tches.v2025.i4.817-847](https://doi.org/10.46586/tches.v2025.i4.817-847). Recovers the Dilithium private key from the challenges and responses of rejected signatures, extracted from power-consumption traces of an ARM Cortex-M4: the candidates that Exhibit 1 shows being discarded must stay secret too, and the loop's timing is not its only leak.
- **SHA-3 and SHAKE component functions.** National Institute of Standards and Technology (US). SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions. FIPS 202, 2015. [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202). The hash and extendable-output function specification used by ML-DSA.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)
- [Falcon Seal](https://systemslibrarian.github.io/crypto-lab-falcon-seal/)
- [SPHINCS+ Ledger](https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/)
- [Hybrid Sign](https://systemslibrarian.github.io/crypto-lab-hybrid-sign/)
- [Kyber Vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)

<!-- END GENERATED RELATED DEMOS -->

The page and these two lists share `src/reading.json` and `src/related.json`. Run `npm run reading:write` in the application directory after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

---

_Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite._

_"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31_
