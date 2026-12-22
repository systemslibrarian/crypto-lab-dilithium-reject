/**
 * The simulated signers of Exhibit 6's broken (hypothetical) scenario.
 *
 * Moved here unchanged from `worker.ts`, so that the worker and the Challenge
 * (`challenge/which-signer.ts`) draw their populations with the same code. A
 * simulated signer is a calibrated coin flip per candidate: it is not the real
 * FIPS 204 loop, and the leaky one models a defect the real scheme is designed
 * not to have.
 */

/** Signatures per population in the broken scenario. */
export const KS_LEAKY_N = 1000;
/** How far the hypothetical leaky signer's acceptance probability drops below the faithful one. */
export const LEAK_DELTA = 0.06;

/** The leaky signer's acceptance probability, for a faithful probability and a leak size. */
export function leakyAcceptance(honestP: number, leakDelta: number): number {
  return Math.max(0.05, honestP - leakDelta);
}

const yieldLoop = (): Promise<void> => new Promise((r) => setTimeout(r, 0));

/** Simulated geometric population at acceptance probability p. */
export async function simulatedPopulation(p: number, n: number, onProgress: (done: number) => void): Promise<number[]> {
  const counts: number[] = [];
  for (let i = 0; i < n; i += 1) {
    let k = 1;
    // Direct geometric draw — same model as simulateRejectionTrace, minus the
    // per-iteration record cost, so leak-mode populations build instantly.
    const buf = new Uint32Array(1);
    for (;;) {
      crypto.getRandomValues(buf);
      if ((buf[0] ?? 0) / 0x100000000 < p) break;
      k += 1;
    }
    counts.push(k);
    if ((i + 1) % 200 === 0) {
      onProgress(i + 1);
      await yieldLoop();
    }
  }
  onProgress(n);
  return counts;
}
