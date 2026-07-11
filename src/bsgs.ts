/**
 * Baby-step Giant-step table for small discrete logarithm over BN254 G1.
 * Solves k·P = R for k ∈ [-maxValue, maxValue].
 *
 * Build cost: O(√maxValue) G1 additions + O(√maxValue) affine conversions.
 * Query cost: O(√maxValue) G1 additions + O(√maxValue) hash-map lookups.
 *
 * For maxValue ≤ 1 000 000 the build typically takes < 100 ms in Node.js.
 */
import { G1, ZERO, add, mul, neg, isZero, ptKey } from './bn254.js';
import type { G1Pt } from './bn254.js';

export class BSGSTable {
  private readonly m: bigint;
  private readonly table: Map<string, bigint>;
  private readonly negMP: G1Pt;

  constructor(readonly maxValue: bigint) {
    if (maxValue < 0n) throw new Error('maxValue must be ≥ 0');
    // m ≈ ⌈√maxValue⌉ + 1 so m² ≥ maxValue
    this.m = BigInt(Math.ceil(Math.sqrt(Number(maxValue)))) + 1n;

    this.table = new Map<string, bigint>();
    let cur: G1Pt = ZERO;
    for (let i = 0n; i <= this.m; i++) {
      this.table.set(ptKey(cur), i);
      cur = add(cur, G1);
    }

    // Giant-step decrement: -m·P
    this.negMP = neg(mul(G1, this.m));
  }

  /** Solve k·P = R for k ∈ [0, maxValue].  Returns null if not found. */
  solve(R: G1Pt): bigint | null {
    if (isZero(R)) return 0n;
    let cur = R;
    for (let j = 0n; j <= this.m; j++) {
      const kLow = this.table.get(ptKey(cur));
      if (kLow !== undefined) {
        const k = j * this.m + kLow;
        if (k >= 0n && k <= this.maxValue) return k;
      }
      cur = add(cur, this.negMP);
    }
    return null;
  }

  /**
   * Solve k·P = R for k ∈ [-maxValue, maxValue].
   * Tries positive range first; on miss negates R and tries negative range.
   */
  solveSigned(R: G1Pt): bigint | null {
    const k = this.solve(R);
    if (k !== null) return k;
    const kNeg = this.solve(neg(R));
    if (kNeg !== null) return -kNeg;
    return null;
  }
}
