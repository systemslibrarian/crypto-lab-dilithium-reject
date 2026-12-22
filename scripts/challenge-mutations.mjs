/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/which-signer.ts';
export const testFile = 'src/challenge/which-signer.test.ts';

const sampler = 'src/simulated-signer.ts';
const pageText = 'src/student-challenge.ts';

const contract = 'pins the population size, the one call, both rates and the four values that populations() returns';
const words = "turns the fixture's 32-bit words into the fixture's iteration counts with the lab's sampler";
const judged = 'counts an answer as a win exactly when it equals the hidden bit';
const placed = "puts signer 2's population at A for hidden bit 0 and at B for hidden bit 1";
const rates = 'draws signer 2 at the leaky rate in the first exercise and at the faithful rate after the repair';
const coin = 'takes the hidden bit from the lowest bit of one random byte';
const gameBit = 'gives every fresh game its own hidden bit from that byte';
const order = 'draws both populations before it flips the coin';
const fresh = 'draws new populations for every game';
const errors = 'stops the game on an argument to populations(), a second call or another answer';
const texts = 'explains every outcome in plain words';
const record = 'keeps a post-game record of the bit, the answer, the rates and both totals';
const panel = 'plays its own game in each exercise on the page and shows numbers that follow from the constants';

export const mutations = [
  // The win condition.
  {
    name: 'the opposite answer wins',
    owner: judged,
    before: 'won: guess === game.bit };',
    after: 'won: guess !== game.bit };',
  },
  { name: 'every answer wins', owner: judged, before: 'won: guess === game.bit };', after: 'won: true };' },
  {
    name: 'the answer 1 always wins',
    owner: judged,
    before: 'won: guess === game.bit };',
    after: 'won: guess === 1 };',
  },
  {
    name: 'the reported hidden bit is the answer',
    owner: judged,
    before: 'return { bit: game.bit, guess,',
    after: 'return { bit: guess, guess,',
  },
  {
    name: 'the advantage is measured with the wrong bit',
    owner: judged,
    before: 'distinguishing: { bit: result.bit, guess: result.guess },',
    after: 'distinguishing: { bit: result.guess, guess: result.guess },',
  },
  {
    name: 'the page decides without the evaluation',
    owner: judged,
    before: 'won: result.won,',
    after: 'won: result.guess === 0,',
  },

  // Which population is signer 2's, and the rates the two signers use.
  {
    name: 'signer 2 is always population A',
    owner: placed,
    before: 'return bit === 0 ? { bit, a: signer2, b: signer1 } : { bit, a: signer1, b: signer2 };',
    after: 'return { bit, a: signer2, b: signer1 };',
  },
  {
    name: 'the placement is the other way round',
    owner: placed,
    before: 'return bit === 0 ? { bit, a: signer2, b: signer1 }',
    after: 'return bit === 1 ? { bit, a: signer2, b: signer1 }',
  },
  {
    name: 'both lists are one population',
    owner: placed,
    before: 'const signer2 = await simulatedPopulation(SIGNER_2_RATE[setting], POPULATION_SIZE, quiet);',
    after: 'const signer2 = signer1;',
  },
  {
    name: 'signer 2 is drawn at the faithful rate',
    owner: rates,
    before: 'const signer2 = await simulatedPopulation(SIGNER_2_RATE[setting], POPULATION_SIZE, quiet);',
    after: 'const signer2 = await simulatedPopulation(FAITHFUL_RATE, POPULATION_SIZE, quiet);',
  },
  {
    name: "signer 1 is drawn at signer 2's rate",
    owner: rates,
    before: 'const signer1 = await simulatedPopulation(FAITHFUL_RATE, POPULATION_SIZE, quiet);',
    after: 'const signer1 = await simulatedPopulation(SIGNER_2_RATE[setting], POPULATION_SIZE, quiet);',
  },
  {
    name: 'the repaired signer still leaks',
    owner: rates,
    before: "'repaired-signer': FAITHFUL_RATE,",
    after: "'repaired-signer': leakyAcceptance(FAITHFUL_RATE, LEAK_DELTA),",
  },
  {
    name: 'the leaky signer does not leak',
    owner: contract,
    before: "'leaky-signer': leakyAcceptance(FAITHFUL_RATE, LEAK_DELTA),",
    after: "'leaky-signer': FAITHFUL_RATE,",
  },
  {
    name: 'signer 1 uses the ML-DSA-44 rate',
    owner: contract,
    before: "export const FAITHFUL_RATE = PRESETS['ML-DSA-65'].acceptance;",
    after: "export const FAITHFUL_RATE = PRESETS['ML-DSA-44'].acceptance;",
  },
  {
    name: 'the leak is half as large',
    owner: contract,
    file: sampler,
    before: 'return Math.max(0.05, honestP - leakDelta);',
    after: 'return Math.max(0.05, honestP - leakDelta / 2);',
  },
  {
    name: 'the leak size changes',
    owner: contract,
    file: sampler,
    before: 'export const LEAK_DELTA = 0.06;',
    after: 'export const LEAK_DELTA = 0.05;',
  },

  // The lab's sampler.
  {
    name: 'a signature needs one candidate fewer',
    owner: words,
    file: sampler,
    before: 'let k = 1;',
    after: 'let k = 0;',
  },
  {
    name: 'the sampler accepts the large words',
    owner: words,
    file: sampler,
    before: 'if ((buf[0] ?? 0) / 0x100000000 < p) break;',
    after: 'if ((buf[0] ?? 0) / 0x100000000 >= 1 - p) break;',
  },
  {
    name: 'the sampler divides by 2^31',
    owner: words,
    file: sampler,
    before: 'if ((buf[0] ?? 0) / 0x100000000 < p) break;',
    after: 'if ((buf[0] ?? 0) / 0x80000000 < p) break;',
  },

  // Sizes and limits.
  {
    name: 'populations have 100 signatures',
    owner: contract,
    before: 'export const POPULATION_SIZE = KS_LEAKY_N;',
    after: 'export const POPULATION_SIZE = 100;',
  },
  {
    name: 'the broken scenario has 500 signatures',
    owner: contract,
    file: sampler,
    before: 'export const KS_LEAKY_N = 1000;',
    after: 'export const KS_LEAKY_N = 500;',
  },
  {
    name: 'two calls are allowed',
    owner: contract,
    before: 'export const CALL_LIMIT = 1;',
    after: 'export const CALL_LIMIT = 2;',
  },
  { name: 'the call is not counted', owner: errors, before: 'counted: true,', after: 'counted: false,' },
  { name: 'the budget is not the call limit', owner: errors, before: 'budget: CALL_LIMIT,', after: 'budget: 1000,' },

  // Fresh randomness.
  {
    name: 'the hidden bit is always 0',
    owner: coin,
    before: 'return ((coin[0] ?? 0) & 1) as 0 | 1;',
    after: 'return 0;',
  },
  {
    name: 'the hidden bit is the second lowest bit',
    owner: coin,
    before: 'return ((coin[0] ?? 0) & 1) as 0 | 1;',
    after: 'return (((coin[0] ?? 0) >> 1) & 1) as 0 | 1;',
  },
  { name: 'every game has hidden bit 0', owner: gameBit, before: 'fixedBit ?? hiddenBit()', after: 'fixedBit ?? 0' },
  {
    name: 'the coin is flipped before the lists are drawn',
    owner: order,
    before:
      'const signer1 = await simulatedPopulation(FAITHFUL_RATE, POPULATION_SIZE, quiet);\n  const signer2 = await simulatedPopulation(SIGNER_2_RATE[setting], POPULATION_SIZE, quiet);\n  // The coin comes last, as the page says, so neither list can depend on it.\n  const bit = fixedBit ?? hiddenBit();',
    after:
      'const bit = fixedBit ?? hiddenBit();\n  const signer1 = await simulatedPopulation(FAITHFUL_RATE, POPULATION_SIZE, quiet);\n  const signer2 = await simulatedPopulation(SIGNER_2_RATE[setting], POPULATION_SIZE, quiet);',
  },
  {
    name: 'the same game is played again and again',
    owner: fresh,
    before: 'const game = options.game ?? (await drawGame(setting));',
    after:
      'const kept = SIGNER_2_NAME as unknown as Record<string, SignerGame>;\n  const game = options.game ?? (kept[`${setting} again`] ??= await drawGame(setting));',
  },

  // What populations() hands out.
  {
    name: 'populations() discloses the hidden bit',
    owner: contract,
    before: 'rate_2: SIGNER_2_RATE[setting] };',
    after: 'rate_2: SIGNER_2_RATE[setting], bit: game.bit };',
  },
  {
    name: 'the rates are sent the other way round',
    owner: contract,
    before: 'rate_1: FAITHFUL_RATE, rate_2: SIGNER_2_RATE[setting] };',
    after: 'rate_1: SIGNER_2_RATE[setting], rate_2: FAITHFUL_RATE };',
  },
  {
    name: 'a and b are sent the other way round',
    owner: contract,
    before: 'return { a: [...game.a], b: [...game.b],',
    after: 'return { a: [...game.b], b: [...game.a],',
  },

  // Errors.
  {
    name: 'an argument to populations() is ignored',
    owner: errors,
    before: 'if (!empty) throw',
    after: "if (!empty && argument === 'a') throw",
  },
  {
    name: 'an empty list counts as an argument',
    owner: errors,
    before: '(Array.isArray(argument) && argument.length === 0)',
    after: '(Array.isArray(argument) && argument.length === 1)',
  },
  {
    name: 'any number is an answer',
    owner: errors,
    before: 'if (raw === 0 || raw === 1) return raw;',
    after: "if (typeof raw === 'number') return raw as 0 | 1;",
  },
  {
    name: 'true and false are answers',
    owner: errors,
    before: 'if (raw === 0 || raw === 1) return raw;',
    after: "if (raw === 0 || raw === 1 || typeof raw === 'boolean') return Number(raw) as 0 | 1;",
  },
  {
    name: 'text is an answer',
    owner: errors,
    before: 'if (raw === 0 || raw === 1) return raw;',
    after: "if (raw === 0 || raw === 1 || raw === '0' || raw === '1') return Number(raw) as 0 | 1;",
  },

  // What the student reads after a game.
  {
    name: 'the message names the population of the answer',
    owner: texts,
    before: 'population ${LETTER[result.bit]} came from signer 2',
    after: 'population ${LETTER[result.guess]} came from signer 2',
  },
  {
    name: 'a lost game is called correct',
    owner: texts,
    before: "title: 'Wrong population',",
    after: "title: 'Correct',",
  },
  {
    name: 'the message names the wrong signer',
    owner: texts,
    before: "'repaired-signer': 'the repaired signer',",
    after: "'repaired-signer': 'the leaky signer',",
  },
  {
    name: 'the totals count signatures',
    owner: texts,
    before: 'population.reduce((sum, count) => sum + count, 0)',
    after: 'population.length',
  },
  {
    name: 'the message shows total A twice',
    owner: texts,
    before: 'and population B needed ${totalIterations(game.b)}',
    after: 'and population B needed ${totalIterations(game.a)}',
  },

  // The two exercises on the page.
  {
    name: 'the second exercise plays the leaky game',
    owner: panel,
    file: pageText,
    before: "createGame: () => createWhichSignerChallenge('repaired-signer'),",
    after: "createGame: () => createWhichSignerChallenge('leaky-signer'),",
  },
  {
    name: 'the first exercise plays the repaired game',
    owner: panel,
    file: pageText,
    before: "createGame: () => createWhichSignerChallenge('leaky-signer'),",
    after: "createGame: () => createWhichSignerChallenge('repaired-signer'),",
  },
  {
    name: 'the page shows another difference of the totals',
    owner: panel,
    file: pageText,
    before: 'about 2292 more candidates',
    after: 'about 2229 more candidates',
  },

  // The post-game record.
  {
    name: "the record names the answer's population",
    owner: record,
    before: 'signer_2_population: LETTER[result.bit],',
    after: 'signer_2_population: LETTER[result.guess],',
  },
  {
    name: 'the record shows total A twice',
    owner: record,
    before: 'total_b: totalIterations(game.b),',
    after: 'total_b: totalIterations(game.a),',
  },
  {
    name: 'the record names the wrong exercise',
    owner: record,
    before: 'exercise: setting,',
    after: "exercise: 'leaky-signer',",
  },
  {
    name: 'the record shows the leaky rate after the repair',
    owner: record,
    before: 'rate_2: SIGNER_2_RATE[setting],\n',
    after: "rate_2: SIGNER_2_RATE['leaky-signer'],\n",
  },
];
