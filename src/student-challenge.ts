/**
 * The words and settings of the Challenge panel. The panel itself is a shared component.
 * The game and its rules are in challenge/which-signer.ts.
 */

import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise, type StudentWorkspace } from 'crypto-lab-hidden-bit/experiments';

import leakySignerSolution from '../python/solutions/leaky_signer.py?raw';
import repairedSignerSolution from '../python/solutions/repaired_signer.py?raw';
import leakySignerStarter from '../python/starters/leaky_signer.py?raw';
import repairedSignerStarter from '../python/starters/repaired_signer.py?raw';
import {
  CALL_LIMIT,
  FAITHFUL_RATE,
  POPULATION_SIZE,
  SIGNER_2_RATE,
  createWhichSignerChallenge,
} from './challenge/which-signer';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return 0; }';

const rate = (value: number): string => value.toFixed(4);

const API_HINT = `def adversary(oracle) -> int. Call oracle.populations() with nothing between the parentheses. It returns a dictionary: "a" and "b" are two lists of ${POPULATION_SIZE} whole numbers, and "rate_1" and "rate_2" are the acceptance probabilities of signer 1 and signer 2. Each whole number says how many candidates the signer tried for one signature. The accepted candidate counts too, so the smallest possible number is 1.`;

const INPUT_HINT = 'Return the whole number 0 if population A came from signer 2, or 1 if population B did.';

const EXPLANATION =
  'Success is the share of games in which your answer equals the hidden bit. The hidden bit is a fair coin, so a program that only guesses wins about half of the games. The signed advantage is 2 × success − 1. It is 1 for a program that is always right, about 0 for a program that only guesses, and −1 for a program that is always wrong. The result describes your program against the two simulated signers of this lab. It says nothing about the timing of a real ML-DSA implementation.';

const BUDGET = `You may call oracle.populations() ${CALL_LIMIT === 1 ? 'once' : `${CALL_LIMIT} times`} per game, and you give one answer per game.`;

const GAME = `Each signer makes ${POPULATION_SIZE} signatures, and the lab writes down how many candidates each signature needed. This gives one list for each signer. Then the lab flips a fair coin, the hidden bit. When it shows 0, signer 2’s list is population A. When it shows 1, signer 2’s list is population B. The other population is signer 1’s list. You receive both populations and both probabilities, but not the hidden bit.`;

const LINKS = [
  {
    href: 'https://doi.org/10.6028/NIST.FIPS.204',
    label: 'FIPS 204 (NIST, 2024): the ML-DSA standard and its signing loop',
  },
  {
    href: 'https://doi.org/10.1007/978-3-642-10366-7_35',
    label: 'V. Lyubashevsky (2009): Fiat–Shamir with Aborts, the idea behind the rejection loop',
  },
];

export const leakySigner: StudentExercise<0 | 1> = {
  id: 'dilithium-leaky-signer',
  label: 'The leaky signer: which population did it make?',
  description:
    'This is the broken scenario of Exhibit 6. Signer 2 is the simulated leaky signer. It stands for a hypothetical implementation whose acceptance probability depends on the secret key. In this game, that probability is lower than signer 1’s.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'distinguishing', explanation: EXPLANATION },
  card: {
    construction: `For every signature, a simulated signer tries candidates until it accepts one. Signer 1 accepts a candidate with probability 1/5.14 = ${rate(FAITHFUL_RATE)}, the reference value for ML-DSA-65 that Exhibit 2 uses. Signer 2 accepts with probability ${rate(SIGNER_2_RATE['leaky-signer'])}, which is 0.06 lower. A fresh random number decides each candidate, so the number of candidates for one signature follows a geometric distribution.`,
    game: GAME,
    budget: BUDGET,
    predict:
      'Before you run anything, work out the average number of candidates per signature for each signer: 1 divided by its probability. How large is the difference after 1000 signatures? Then predict your success rate.',
    links: LINKS,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: leakySignerStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: leakySignerSolution,
    title: 'Compare the two totals',
    prediction:
      'Success of at least 98%, so a signed advantage of at least 0.96. This is a safe lower bound. In a run of 10 or 20 games you will normally see every game won.',
    explanation:
      'A signer with acceptance probability p needs 1/p candidates per signature on average: 5.14 for signer 1 and 7.43 for signer 2. After 1000 signatures, signer 2 has needed about 2292 more candidates in total. The random spread of this difference (its standard deviation) is only about 263, so the larger total almost always belongs to signer 2. Cantelli’s inequality turns these two numbers into a lower bound: the attack wins at least 98.7% of the games. No other program has a better chance of winning. To see why, compare how likely these two lists are when A came from signer 2 with how likely they are when B did. Only the difference between the two totals matters for this comparison, and signer 2 is always the more likely source of the larger total. The repaired signer in the second exercise accepts as often as signer 1, so there the difference disappears. Both signers are simulations. This result says nothing about whether the iteration counts of a real ML-DSA signer depend on its key.',
  },
  createGame: () => createWhichSignerChallenge('leaky-signer'),
};

export const repairedSigner: StudentExercise<0 | 1> = {
  id: 'dilithium-repaired-signer',
  label: 'The repaired signer: run the same attack again',
  description:
    'Signer 2 has been repaired. It now accepts a candidate with the same probability as signer 1, whatever its key is. Everything else stays the same.',
  inputHint: `${INPUT_HINT} Use the program from the first exercise without changes. Your code stays in the editor when you choose another exercise.`,
  apiHint: API_HINT,
  metric: { kind: 'distinguishing', explanation: EXPLANATION },
  card: {
    construction: `Both signers now accept a candidate with probability 1/5.14 = ${rate(SIGNER_2_RATE['repaired-signer'])}, so rate_1 and rate_2 are equal. Signer 2 still makes its own list, but its numbers follow the same distribution as signer 1’s.`,
    game: GAME,
    budget: BUDGET,
    predict:
      'Before you run anything, predict the success rate of your program from the first exercise. Could any program do better here?',
    links: LINKS,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: repairedSignerStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: repairedSignerSolution,
    title: 'The same comparison learns nothing',
    prediction:
      'You win half of the games on average: 50% success, signed advantage 0. One run of 20 games usually shows between 5 and 15 wins.',
    explanation:
      'Both lists now come from the same distribution, and the lab makes them before it flips the coin. Which total is larger therefore has nothing to do with which list is signer 2’s, and this program is right in half of the games on average. The same is true for every program: two such lists are equally likely for both values of the hidden bit, so they tell you nothing about it. This shows that the attack fails against the repaired simulation. It does not prove that a real ML-DSA implementation leaks nothing.',
  },
  createGame: () => createWhichSignerChallenge('repaired-signer'),
};

export function mountDilithiumRejectChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [leakySigner, repairedSigner],
    kind: 'Distinguish',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Find out which of two populations of iteration counts came from the leaky signer.',
    intro:
      'In the broken scenario of Exhibit 6, you compared two populations by eye and guessed which signer leaks. Now you write that decision in Python and measure how often it is right. Your program receives one population from each of two simulated signers: a list of 1000 iteration counts, which say how many candidates the signer tried for each signature. In the second exercise, you run the same program after the leak has been repaired.',
    rules:
      'Every game makes two new populations with the lab’s simulated signers and flips a fair coin, the hidden bit. When the bit is 0, population A came from signer 2. When it is 1, population B came from signer 2. You win a game when your answer equals the hidden bit. A Python exception, an argument to populations(), a second call, an answer other than 0 or 1, or a timeout stops the run as an error. An error is never counted as a win or a loss.',
    worlds: [
      { label: 'HIDDEN BIT 0', title: 'A came from signer 2', description: 'The right answer is 0.' },
      { label: 'HIDDEN BIT 1', title: 'B came from signer 2', description: 'The right answer is 1.' },
    ],
    worldsLabel: 'The two possible cases in every game',
    runtimeHint:
      'Every game starts your program again from the beginning, with two new populations and a new hidden bit. Your Python runs inside this page, separate from the lab’s own code, so it cannot read the hidden bit. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received in the last game (the two lists, shortened, and both probabilities) and which population came from signer 2.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Run the starter without changing it. It always answers 0. Compare its wins with the number of games in which the hidden bit was 0.',
        'Calculate the average number of candidates per signature for each signer, and the expected difference between the two totals after 1000 signatures. Write down your predicted success rate.',
        'Write the attack, run 20 games and compare the result with your prediction.',
        'Change your program so that it uses only the first 10 numbers of each list: a[:10] and b[:10]. Predict the success rate, then measure it. Explain the difference.',
        'Run your program in the second exercise. Explain the result: what does it show, and what does it not show?',
      ],
      handIn:
        'Hand in your program, the results of steps 3, 4 and 5 (use the button “Export experiment JSON” after each run) and your answers to steps 2, 4 and 5.',
    },
    defaultTrials: 10,
    maxTrials: 50,
    pythonKit: { href: 'dilithium-reject-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'dilithium-reject-challenge.json',
  });
}
