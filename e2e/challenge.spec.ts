import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Distinguish',
  level: 'Advanced',
  kit: 'dilithium-reject-python-kit.zip',
  reading: '#further-reading',
  readingItems: 2,
  define: 'def adversary(oracle) -> int:',
  /** Programs that break a rule of the game, and words the error must contain. */
  misuse: [
    { body: 'return 7', says: /must return the number 0 or 1/ },
    { body: 'oracle.populations("A")\n    return 0', says: /oracle\.populations\(\) with nothing between/ },
    { body: 'oracle.populations()\n    oracle.populations()\n    return 0', says: /allows 1 oracle call/ },
  ],
};

const LEAKY = program('solutions/leaky_signer.py');
const REPAIRED = {
  id: 'dilithium-repaired-signer',
  starter: program('starters/repaired_signer.py'),
  solution: program('solutions/repaired_signer.py'),
};

/**
 * The control compares the number of signatures in place of the totals. Both lists always hold 1000,
 * so it always answers 1 and wins only the games with hidden bit 1.
 * The worked attack loses a leaky game with probability below 1e-17 (Chernoff bound, see the README),
 * so the shared test may expect it to win every one of its 10 games.
 */
const EXERCISES: { id: string; starter: string; solution: string; control: string; controlSays: string }[] = [
  {
    id: 'dilithium-leaky-signer',
    starter: program('starters/leaky_signer.py'),
    solution: LEAKY,
    control: LEAKY.replace('total_a = sum(a)', 'total_a = len(a)').replace('total_b = sum(b)', 'total_b = len(b)'),
    controlSays: 'The hidden bit was',
  },
];

/** The table that counts the answers separately for hidden bit 0 and hidden bit 1. */
async function answers(page: Page): Promise<Record<string, number>> {
  const read = async (id: string): Promise<number> => Number(await page.locator(`#${id}`).textContent());
  return {
    zeros: await read('student-bit0-total'),
    ones: await read('student-bit1-total'),
    zeroAnswered1: await read('student-bit0-guess1'),
    oneAnswered1: await read('student-bit1-guess1'),
  };
}

test.describe('Which signer exercises', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the control really differs from the solution and always answers 1', async ({ page }) => {
    expect(EXERCISES[0]!.control).not.toBe(LEAKY);
    expect(EXERCISES[0]!.control).toContain('total_a = len(a)');
    expect(EXERCISES[0]!.control).toContain('total_b = len(b)');
    await page.goto('./#challenge');
    const won = await wins(page, EXERCISES[0]!.control, 20);
    const count = await answers(page);
    expect([count.zeroAnswered1, count.oneAnswered1]).toEqual([count.zeros, count.ones]);
    expect(won).toBe(count.ones);
  });

  test('swapping the two answers loses every leaky game', async ({ page }) => {
    await page.goto('./#challenge');
    const swapped = LEAKY.replace('return 0 if total_a > total_b else 1', 'return 1 if total_a > total_b else 0');
    expect(swapped).not.toBe(LEAKY);
    expect(await wins(page, swapped)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Wrong population');
  });

  test('after the repair the same attack only guesses', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption(REPAIRED.id);
    await expect(page.locator('#student-code')).toHaveValue(REPAIRED.starter);
    expect(REPAIRED.starter).toContain(LAB.define);
    expect(REPAIRED.solution.slice(REPAIRED.solution.indexOf('total_a'))).toBe(LEAKY.slice(LEAKY.indexOf('total_a')));

    // The starter always answers 0, so it wins exactly the games with hidden bit 0.
    const starterWins = await wins(page, REPAIRED.starter, 20);
    let count = await answers(page);
    expect(count.zeros! + count.ones!).toBe(20);
    expect([count.zeroAnswered1, count.oneAnswered1]).toEqual([0, 0]);
    expect(starterWins).toBe(count.zeros);

    // Every program wins half of the repaired games. 0 or 20 wins in 20 has a chance of 2 to the power -19.
    const solutionWins = await wins(page, REPAIRED.solution, 20);
    count = await answers(page);
    expect(count.zeros! + count.ones!).toBe(20);
    expect(solutionWins).toBeGreaterThan(0);
    expect(solutionWins).toBeLessThan(20);
    await expect(page.locator('#student-trial')).toContainText('the repaired signer');

    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-worked-code')).toHaveText(REPAIRED.solution);
    await page.locator('#student-load-worked').click();
    await expect(page.locator('#student-code')).toHaveValue(REPAIRED.solution);
  });
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control do not`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      // In this lab a guess is right half of the time. 20 wins in 20 games by luck: 2 to the power -20.
      expect(await wins(page, exercise.starter, 20)).toBeLessThan(20);
      expect(await wins(page, exercise.control, 20)).toBeLessThan(20);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
