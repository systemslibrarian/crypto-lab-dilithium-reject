import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { PRESETS } from '../instrumented-sign';
import { KS_LEAKY_N, LEAK_DELTA, leakyAcceptance, simulatedPopulation } from '../simulated-signer';
import { leakySigner, repairedSigner } from '../student-challenge';
import {
  CALL_LIMIT,
  FAITHFUL_RATE,
  POPULATION_SIZE,
  SIGNER_2_RATE,
  createWhichSignerChallenge,
  drawGame,
  evaluateGuess,
  explainGuess,
  hiddenBit,
  readAnswer,
  totalIterations,
  type SignerGame,
  type SignerSetting,
} from './which-signer';

// The game must draw with the lab's own sampler. Wrap it, unchanged, so that a test can see
// which rate each population was drawn at and which array went where.
vi.mock('../simulated-signer', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../simulated-signer')>();
  return { ...actual, simulatedPopulation: vi.fn(actual.simulatedPopulation) };
});

/** Computed with Python fractions and hashlib, independently of this code. */
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/which-signer.json', import.meta.url), 'utf8'),
) as {
  expected_iterations_ml_dsa_65: number;
  leak_delta: number;
  population_size: number;
  call_limit: number;
  rate_1: number;
  rate_2_leaky: number;
  threshold_1: number;
  threshold_2_leaky: number;
  words: number[];
  counts_at_rate_1: number[];
  counts_at_rate_2_leaky: number[];
  cantelli_lower_bound: number;
  judged: {
    a: number[];
    b: number[];
    bit: 0 | 1;
    solution_answer: 0 | 1;
    leaky_correct: { answer: 0 | 1; title: string; detail: string };
    repaired_wrong: { answer: 0 | 1; title: string; detail: string };
  };
};

const SETTINGS: readonly SignerSetting[] = ['leaky-signer', 'repaired-signer'];
const sampler = vi.mocked(simulatedPopulation);

type Given = { a: number[]; b: number[]; rate_1: number; rate_2: number };
const populations = async (game: StudentGame<0 | 1>): Promise<Given> =>
  (await game.oracles.populations!(null)) as unknown as Given;

/** The worked attack: the population that needed more candidates in total came from signer 2. */
const sum = (values: readonly number[]): number => values.reduce((total, value) => total + value, 0);
const attack = (given: Given): 0 | 1 => (sum(given.a) > sum(given.b) ? 0 : 1);
/** The control: the same comparison on the number of signatures, which is always equal. */
const control = (given: Given): 0 | 1 => (given.a.length > given.b.length ? 0 : 1);

const fixed: SignerGame = { bit: fixture.judged.bit, a: fixture.judged.a, b: fixture.judged.b };

/** Feed crypto.getRandomValues from a list: 32-bit words for Uint32Array, bytes for Uint8Array. */
function feed(words: readonly number[], bytes: readonly number[] = []): void {
  const queue = [...words];
  const byteQueue = [...bytes];
  vi.stubGlobal('crypto', {
    getRandomValues<T extends ArrayBufferView>(array: T): T {
      const target = array as unknown as Uint32Array | Uint8Array;
      for (let index = 0; index < target.length; index += 1) {
        const next = target instanceof Uint32Array ? queue.shift() : byteQueue.shift();
        if (next === undefined) throw new Error('the test ran out of random values');
        target[index] = next;
      }
      return array;
    },
  });
}

/** Feed only the random bytes and keep real 32-bit words, so that whole games can be drawn. */
function feedBytes(bytes: readonly number[]): void {
  const real = globalThis.crypto;
  const byteQueue = [...bytes];
  vi.stubGlobal('crypto', {
    getRandomValues<T extends ArrayBufferView>(array: T): T {
      if (array instanceof Uint32Array) return real.getRandomValues(array) as T;
      const target = array as unknown as Uint8Array;
      for (let index = 0; index < target.length; index += 1) {
        const next = byteQueue.shift();
        if (next === undefined) throw new Error('the test ran out of random bytes');
        target[index] = next;
      }
      return array;
    },
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('Which signer Challenge', () => {
  it('pins the population size, the one call, both rates and the four values that populations() returns', async () => {
    expect(POPULATION_SIZE).toBe(fixture.population_size);
    expect(KS_LEAKY_N).toBe(1000);
    expect(CALL_LIMIT).toBe(fixture.call_limit);
    expect(LEAK_DELTA).toBe(fixture.leak_delta);
    expect(FAITHFUL_RATE).toBe(fixture.rate_1);
    expect(FAITHFUL_RATE).toBe(PRESETS['ML-DSA-65'].acceptance);
    expect(1 / FAITHFUL_RATE).toBeCloseTo(fixture.expected_iterations_ml_dsa_65, 12);
    expect(SIGNER_2_RATE['leaky-signer']).toBe(fixture.rate_2_leaky);
    expect(leakyAcceptance(FAITHFUL_RATE, LEAK_DELTA)).toBe(fixture.rate_2_leaky);
    expect(SIGNER_2_RATE['repaired-signer']).toBe(fixture.rate_1);
    // The sampler accepts a word u when u / 2^32 < p: exactly the words below these thresholds.
    expect(Math.ceil(fixture.rate_1 * 2 ** 32)).toBe(fixture.threshold_1);
    expect(Math.ceil(fixture.rate_2_leaky * 2 ** 32)).toBe(fixture.threshold_2_leaky);

    for (const setting of SETTINGS) {
      const given = await populations(await createWhichSignerChallenge(setting, { game: fixed }));
      expect(given).toEqual({
        a: fixture.judged.a,
        b: fixture.judged.b,
        rate_1: fixture.rate_1,
        rate_2: SIGNER_2_RATE[setting],
      });
      expect(Object.keys(given).sort()).toEqual(['a', 'b', 'rate_1', 'rate_2']);
    }
  });

  it("turns the fixture's 32-bit words into the fixture's iteration counts with the lab's sampler", async () => {
    for (const [rate, counts] of [
      [fixture.rate_1, fixture.counts_at_rate_1],
      [fixture.rate_2_leaky, fixture.counts_at_rate_2_leaky],
    ] as const) {
      feed(fixture.words);
      expect(await simulatedPopulation(rate, counts.length, () => {})).toEqual(counts);
      vi.unstubAllGlobals();
    }
    // The first four words sit on both thresholds: one below and one at each.
    expect(fixture.words.slice(0, 4)).toEqual([
      fixture.threshold_1 - 1,
      fixture.threshold_1,
      fixture.threshold_2_leaky - 1,
      fixture.threshold_2_leaky,
    ]);
  });

  it('counts an answer as a win exactly when it equals the hidden bit', async () => {
    for (const bit of [0, 1] as const) {
      for (const guess of [0, 1] as const) {
        const game: SignerGame = { ...fixed, bit };
        expect(evaluateGuess(guess, game)).toEqual({ bit, guess, won: guess === bit });
        const challenge = await createWhichSignerChallenge('leaky-signer', { game });
        await populations(challenge);
        const outcome = await challenge.finish(challenge.parseResult(guess));
        expect(outcome.won).toBe(guess === bit);
        expect(outcome.distinguishing).toEqual({ bit, guess });
        expect(outcome.title).toBe(guess === bit ? 'Correct' : 'Wrong population');
      }
    }
    const { leaky_correct: right, repaired_wrong: wrong } = fixture.judged;
    const won = await createWhichSignerChallenge('leaky-signer', { game: fixed });
    expect(await won.finish(won.parseResult(right.answer))).toMatchObject({
      won: true,
      title: right.title,
      detail: right.detail,
    });
    const lost = await createWhichSignerChallenge('repaired-signer', { game: fixed });
    expect(await lost.finish(lost.parseResult(wrong.answer))).toMatchObject({
      won: false,
      title: wrong.title,
      detail: wrong.detail,
    });
    expect(attack({ ...fixture.judged, rate_1: 0, rate_2: 0 })).toBe(fixture.judged.solution_answer);
  });

  it("puts signer 2's population at A for hidden bit 0 and at B for hidden bit 1", async () => {
    for (const bit of [0, 1] as const) {
      sampler.mockClear();
      const game = await drawGame('leaky-signer', bit);
      const [signer1, signer2] = await Promise.all(
        sampler.mock.results.map((result) => result.value as Promise<number[]>),
      );
      expect(game.bit).toBe(bit);
      expect(bit === 0 ? [game.a, game.b] : [game.b, game.a]).toEqual([signer2, signer1]);
      expect(game.a).not.toBe(game.b);
    }
  });

  it('draws signer 2 at the leaky rate in the first exercise and at the faithful rate after the repair', async () => {
    for (const setting of SETTINGS) {
      sampler.mockClear();
      await drawGame(setting, 0);
      expect(sampler.mock.calls.map(([rate, size]) => [rate, size])).toEqual([
        [fixture.rate_1, fixture.population_size],
        [setting === 'leaky-signer' ? fixture.rate_2_leaky : fixture.rate_1, fixture.population_size],
      ]);
    }
    sampler.mockClear();
    await createWhichSignerChallenge('repaired-signer');
    expect(sampler.mock.calls.map(([rate]) => rate)).toEqual([fixture.rate_1, fixture.rate_1]);
  });

  it('takes the hidden bit from the lowest bit of one random byte', () => {
    for (const [byte, bit] of [
      [0b10, 0],
      [0b11, 1],
      [0xfe, 0],
      [0x01, 1],
    ] as const) {
      feed([], [byte]);
      expect(hiddenBit()).toBe(bit);
      vi.unstubAllGlobals();
    }
    const seen = new Set(Array.from({ length: 64 }, () => hiddenBit()));
    expect(seen).toEqual(new Set([0, 1]));
  });

  it('gives every fresh game its own hidden bit from that byte', async () => {
    for (const [byte, bit] of [
      [0b10, 0],
      [0b11, 1],
    ] as const) {
      feedBytes([byte]);
      const game = await createWhichSignerChallenge('repaired-signer');
      expect((await game.finish(0)).distinguishing).toEqual({ bit, guess: 0 });
      vi.unstubAllGlobals();
    }
  });

  it('draws both populations before it flips the coin', async () => {
    const real = globalThis.crypto;
    const order: string[] = [];
    vi.stubGlobal('crypto', {
      getRandomValues<T extends ArrayBufferView<ArrayBuffer>>(array: T): T {
        order.push(array.constructor.name);
        return real.getRandomValues(array);
      },
    });
    await drawGame('leaky-signer');
    expect(order.filter((name) => name === 'Uint8Array')).toHaveLength(1);
    expect(order.at(-1)).toBe('Uint8Array');
    // At least one 32-bit word for each of the 2000 signatures came first.
    expect(order.length).toBeGreaterThan(2 * fixture.population_size);
  });

  it('draws new populations for every game', async () => {
    const [first, second] = [await drawGame('repaired-signer', 0), await drawGame('repaired-signer', 0)];
    expect(first.a).not.toEqual(second.a);
    expect(first.b).not.toEqual(second.b);
    // One game after the other, as the page plays them: a game kept from earlier must not come back.
    const given: Given[] = [];
    for (let game = 0; game < 2; game += 1) {
      given.push(await populations(await createWhichSignerChallenge('leaky-signer')));
    }
    expect(given[0]!.a).not.toEqual(given[1]!.a);
    for (const { a, b } of given) {
      expect([a.length, b.length]).toEqual([fixture.population_size, fixture.population_size]);
      expect([...a, ...b].every((count) => Number.isInteger(count) && count >= 1)).toBe(true);
    }
  });

  it('is won by the worked attack in fresh leaky games, while the control only follows the hidden bit', async () => {
    // The worked attack loses one game with probability below 1e-17 (Chernoff bound, see the README).
    for (let trial = 0; trial < 10; trial += 1) {
      const game = await createWhichSignerChallenge('leaky-signer');
      const given = await populations(game);
      expect(await game.finish(game.parseResult(attack(given)))).toMatchObject({ won: true, title: 'Correct' });

      const other = await createWhichSignerChallenge('leaky-signer');
      const answer = control(await populations(other));
      expect(answer).toBe(1);
      const outcome = await other.finish(other.parseResult(answer));
      expect(outcome.won).toBe(outcome.distinguishing!.bit === 1);
    }
  });

  it('stops the game on an argument to populations(), a second call or another answer', async () => {
    for (const empty of [null, undefined, []]) {
      const game = await createWhichSignerChallenge('leaky-signer', { game: fixed });
      await expect(game.oracles.populations!(empty)).resolves.toBeTruthy();
    }
    for (const argument of [0, false, 'a', [1], { a: 1 }]) {
      const game = await createWhichSignerChallenge('leaky-signer', { game: fixed });
      await expect(game.oracles.populations!(argument)).rejects.toThrow(
        'Call oracle.populations() with nothing between the parentheses.',
      );
      await expect(game.finish(0)).rejects.toThrow('This game has ended');
    }
    // The budget is checked first: a second call is named, not its argument.
    for (const argument of [null, 'a']) {
      const twice = await createWhichSignerChallenge('repaired-signer', { game: fixed });
      await populations(twice);
      await expect(twice.oracles.populations!(argument)).rejects.toThrow(
        'Over budget: this game allows 1 oracle call, and your program made call number 2 (oracle.populations)',
      );
      await expect(twice.finish(0)).rejects.toThrow('This game has ended');
    }

    for (const answer of [2, -1, 0.5, '0', '1', true, false, null, undefined, [0], { answer: 0 }]) {
      expect(() => readAnswer(answer)).toThrow('adversary(oracle) must return the whole number 0 or 1');
    }
    expect([readAnswer(0), readAnswer(1)]).toEqual([0, 1]);

    const finished = await createWhichSignerChallenge('leaky-signer', { game: fixed });
    await finished.finish(0);
    await expect(finished.oracles.populations!(null)).rejects.toThrow('This game has ended');
    expect(Object.keys(finished.oracles)).toEqual(['populations']);
  });

  it('explains every outcome in plain words', () => {
    const totals = 'Population A needed 10 candidates in total, and population B needed 5.';
    for (const bit of [0, 1] as const) {
      const game: SignerGame = { ...fixed, bit };
      const letter = bit === 0 ? 'A' : 'B';
      const other = bit === 0 ? 'B' : 'A';
      expect(explainGuess(evaluateGuess(bit, game), game, 'leaky-signer')).toEqual({
        title: 'Correct',
        detail: `The hidden bit was ${bit}: population ${letter} came from signer 2, the leaky signer. Your program answered ${bit}. ${totals}`,
      });
      const guess = (1 - bit) as 0 | 1;
      expect(explainGuess(evaluateGuess(guess, game), game, 'repaired-signer')).toEqual({
        title: 'Wrong population',
        detail: `The hidden bit was ${bit}: population ${letter} came from signer 2, the repaired signer. Your program answered ${guess}, which names population ${other}. ${totals}`,
      });
    }
    expect(totalIterations(fixture.judged.a)).toBe(10);
  });

  it('keeps a post-game record of the bit, the answer, the rates and both totals', async () => {
    const game = await createWhichSignerChallenge('repaired-signer', { game: { ...fixed, bit: 1 } });
    await populations(game);
    const outcome = await game.finish(game.parseResult(0));
    expect(outcome.record).toEqual({
      exercise: 'repaired-signer',
      hidden_bit: 1,
      answer: 0,
      signer_2_population: 'B',
      rate_1: fixture.rate_1,
      rate_2: fixture.rate_1,
      signatures_per_population: 4,
      total_a: 10,
      total_b: 5,
    });
    expect(outcome.queries).toHaveLength(1);
    expect(outcome.queries[0]!.method).toBe('populations');
  });

  it('plays its own game in each exercise on the page and shows numbers that follow from the constants', async () => {
    const first = (await leakySigner.createGame()) as StudentGame<0 | 1>;
    const second = (await repairedSigner.createGame()) as StudentGame<0 | 1>;
    expect((await populations(first)).rate_2).toBe(fixture.rate_2_leaky);
    expect((await populations(second)).rate_2).toBe(fixture.rate_1);

    const [p1, p2, n] = [fixture.rate_1, fixture.rate_2_leaky, fixture.population_size];
    const difference = n * (1 / p2 - 1 / p1);
    const spread = Math.sqrt(n * ((1 - p1) / p1 ** 2 + (1 - p2) / p2 ** 2));
    const bound = Math.floor(fixture.cantelli_lower_bound * 1000) / 10;
    const text = leakySigner.worked!.explanation;
    for (const words of [
      `${(1 / p1).toFixed(2)} for signer 1 and ${(1 / p2).toFixed(2)} for signer 2`,
      `After ${n} signatures, signer 2 has needed about ${Math.round(difference)} more candidates`,
      `(its standard deviation) is only about ${Math.round(spread)},`,
      `wins at least ${bound}% of the games`,
    ]) {
      expect(text).toContain(words);
    }
    expect(leakySigner.card!.construction).toContain(`1/5.14 = ${p1.toFixed(4)},`);
    expect(leakySigner.card!.construction).toContain(`probability ${p2.toFixed(4)}, which is ${LEAK_DELTA} lower`);
    expect(repairedSigner.card!.construction).toContain(`1/5.14 = ${p1.toFixed(4)},`);
  });

  // Statistics only, so that no deliberate mistake depends on chance. In the repaired game the two
  // populations have the same distribution, so every program wins half of the games: 100 games give
  // 25 to 75 wins except with probability below 1e-6.
  it('gives the worked attack only half of the repaired games', async () => {
    let wins = 0;
    for (let trial = 0; trial < 100; trial += 1) {
      const game = await createWhichSignerChallenge('repaired-signer');
      const outcome = await game.finish(game.parseResult(attack(await populations(game))));
      if (outcome.won) wins += 1;
    }
    expect(wins).toBeGreaterThanOrEqual(25);
    expect(wins).toBeLessThanOrEqual(75);
  }, 60_000);
});
