/**
 * Challenge game: two simulated signers each make 1000 signatures, and the student's
 * program says which population of iteration counts came from signer 2.
 *
 * Signer 1 is faithful: it accepts a candidate with the ML-DSA-65 reference probability.
 * Signer 2 is the hypothetical leaky signer of Exhibit 6's broken scenario in the first
 * exercise, and the same signer after a repair in the second. Both populations are drawn
 * with the lab's own sampler, `simulatedPopulation`, the code that the broken scenario
 * runs in the worker. Nothing here re-implements it. This file only chooses the hidden
 * bit, hands out the two populations and compares the answer with the bit.
 *
 * Both signers are simulations. No real ML-DSA key or signature takes part in this game.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { PRESETS } from '../instrumented-sign';
import { KS_LEAKY_N, LEAK_DELTA, leakyAcceptance, simulatedPopulation } from '../simulated-signer';

/** Which signer 2 the game uses: the leaky one, or the same signer after the repair. */
export type SignerSetting = 'leaky-signer' | 'repaired-signer';

/** Signatures in each population: the size of the broken scenario in Exhibit 6. */
export const POPULATION_SIZE = KS_LEAKY_N;
/** `oracle.populations()` may be called once per game. */
export const CALL_LIMIT = 1;
/** Signer 1 is faithful: the ML-DSA-65 reference acceptance probability, 1 / 5.14. */
export const FAITHFUL_RATE = PRESETS['ML-DSA-65'].acceptance;
/** Signer 2's acceptance probability in each exercise. */
export const SIGNER_2_RATE: Readonly<Record<SignerSetting, number>> = {
  'leaky-signer': leakyAcceptance(FAITHFUL_RATE, LEAK_DELTA),
  'repaired-signer': FAITHFUL_RATE,
};

const SIGNER_2_NAME: Readonly<Record<SignerSetting, string>> = {
  'leaky-signer': 'the leaky signer',
  'repaired-signer': 'the repaired signer',
};
const LETTER = ['A', 'B'] as const;

/** One game: the hidden bit and the two populations in the order the student sees them. */
export interface SignerGame {
  /** 0: population A came from signer 2. 1: population B came from signer 2. */
  readonly bit: 0 | 1;
  readonly a: readonly number[];
  readonly b: readonly number[];
}

/** A fair hidden bit: the lowest bit of one random byte, as in the broken scenario. */
export function hiddenBit(): 0 | 1 {
  const coin = crypto.getRandomValues(new Uint8Array(1));
  return ((coin[0] ?? 0) & 1) as 0 | 1;
}

const quiet = (): void => {};

/** Both populations, drawn fresh with the lab's sampler, and then placed as the hidden bit says. */
export async function drawGame(setting: SignerSetting, fixedBit?: 0 | 1): Promise<SignerGame> {
  const signer1 = await simulatedPopulation(FAITHFUL_RATE, POPULATION_SIZE, quiet);
  const signer2 = await simulatedPopulation(SIGNER_2_RATE[setting], POPULATION_SIZE, quiet);
  // The coin comes last, as the page says, so neither list can depend on it.
  const bit = fixedBit ?? hiddenBit();
  return bit === 0 ? { bit, a: signer2, b: signer1 } : { bit, a: signer1, b: signer2 };
}

/** The total number of candidates that one population needed. */
export const totalIterations = (population: readonly number[]): number =>
  population.reduce((sum, count) => sum + count, 0);

export interface GuessEvaluation {
  readonly bit: 0 | 1;
  readonly guess: 0 | 1;
  /** The only win condition: the answer equals the hidden bit. */
  readonly won: boolean;
}

export function evaluateGuess(guess: 0 | 1, game: SignerGame): GuessEvaluation {
  return { bit: game.bit, guess, won: guess === game.bit };
}

/** Say what happened in plain sentences. */
export function explainGuess(
  result: GuessEvaluation,
  game: SignerGame,
  setting: SignerSetting,
): { readonly title: string; readonly detail: string } {
  const truth = `The hidden bit was ${result.bit}: population ${LETTER[result.bit]} came from signer 2, ${SIGNER_2_NAME[setting]}.`;
  const totals = `Population A needed ${totalIterations(game.a)} candidates in total, and population B needed ${totalIterations(game.b)}.`;
  return result.won
    ? { title: 'Correct', detail: `${truth} Your program answered ${result.guess}. ${totals}` }
    : {
        title: 'Wrong population',
        detail: `${truth} Your program answered ${result.guess}, which names population ${LETTER[result.guess]}. ${totals}`,
      };
}

export function readAnswer(raw: unknown): 0 | 1 {
  if (raw === 0 || raw === 1) return raw;
  throw new Error(
    'adversary(oracle) must return the whole number 0 or 1: 0 if population A came from signer 2, 1 if population B did.',
  );
}

export interface WhichSignerOptions {
  /** A fixed game for tests. Real games always draw a new one. */
  readonly game?: SignerGame;
}

/** One fresh game for the browser Challenge. */
export async function createWhichSignerChallenge(
  setting: SignerSetting,
  options: WhichSignerOptions = {},
): Promise<StudentGame<0 | 1>> {
  const game = options.game ?? (await drawGame(setting));

  return createBudgetedGame<0 | 1>({
    budget: CALL_LIMIT,
    methods: {
      populations: {
        counted: true,
        run(argument: unknown): WireValue {
          const empty =
            argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.populations() with nothing between the parentheses.');
          return { a: [...game.a], b: [...game.b], rate_1: FAITHFUL_RATE, rate_2: SIGNER_2_RATE[setting] };
        },
      },
    },
    parseResult: readAnswer,
    judge(answer: 0 | 1): KitJudgement {
      const result = evaluateGuess(answer, game);
      return {
        won: result.won,
        ...explainGuess(result, game, setting),
        distinguishing: { bit: result.bit, guess: result.guess },
        record: {
          exercise: setting,
          hidden_bit: result.bit,
          answer: result.guess,
          signer_2_population: LETTER[result.bit],
          rate_1: FAITHFUL_RATE,
          rate_2: SIGNER_2_RATE[setting],
          signatures_per_population: game.a.length,
          total_a: totalIterations(game.a),
          total_b: totalIterations(game.b),
        },
      };
    },
  });
}
