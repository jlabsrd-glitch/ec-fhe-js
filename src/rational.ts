/**
 * EllipticRational — exact rational arithmetic over ℤ (bigint).
 * Mirrors ecfhe/rational.py for the bootstrap-assisted evaluation path.
 */
import type { ERational } from './types.js';

function gcd(a: bigint, b: bigint): bigint {
  a = a < 0n ? -a : a;
  b = b < 0n ? -b : b;
  while (b) { [a, b] = [b, a % b]; }
  return a === 0n ? 1n : a;
}

/** Reduce to lowest terms with positive denominator. */
export function canonical(r: ERational): ERational {
  if (r.b === 0n) throw new Error('zero denominator');
  const g = gcd(r.a < 0n ? -r.a : r.a, r.b < 0n ? -r.b : r.b);
  let a = r.a / g;
  let b = r.b / g;
  if (b < 0n) { a = -a; b = -b; }
  return { a, b };
}

/** Rational addition:  a1/b1 + a2/b2 */
export function addR(r1: ERational, r2: ERational): ERational {
  return canonical({ a: r1.a * r2.b + r2.a * r1.b, b: r1.b * r2.b });
}

/** Rational subtraction: a1/b1 - a2/b2 */
export function subR(r1: ERational, r2: ERational): ERational {
  return canonical({ a: r1.a * r2.b - r2.a * r1.b, b: r1.b * r2.b });
}

/** Rational multiplication: (a1/b1) * (a2/b2) */
export function mulR(r1: ERational, r2: ERational): ERational {
  return canonical({ a: r1.a * r2.a, b: r1.b * r2.b });
}

/** Rational division: (a1/b1) / (a2/b2) */
export function divR(r1: ERational, r2: ERational): ERational {
  if (r2.a === 0n) throw new Error('homomorphic division by zero');
  return canonical({ a: r1.a * r2.b, b: r1.b * r2.a });
}

/** Scale numerator by integer k: k * (a/b) */
export function scalarMulR(r: ERational, k: bigint): ERational {
  return canonical({ a: r.a * k, b: r.b });
}

/** Convert float to rational with precision δ (standard mode: ⌊x·10^δ⌋ / 10^δ). */
export function floatToRational(x: number, delta: number): ERational {
  const scale = BigInt(Math.round(Math.pow(10, delta)));
  const a = BigInt(Math.round(x * Number(scale)));
  return canonical({ a, b: scale });
}

/** Convert integer to rational. */
export function intToRational(x: number): ERational {
  return { a: BigInt(Math.round(x)), b: 1n };
}
