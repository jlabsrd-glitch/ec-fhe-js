/**
 * Thin wrapper over @noble/curves BN254 G1 group.
 * All EC-FHE algorithm modules reference only this file's symbols
 * so swapping the curve backend is a one-knob change.
 */
import { bn254 } from '@noble/curves/bn254';

// BN254 scalar field order  r  (group order n in the papers)
export const ORDER = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export type G1Pt = typeof bn254.G1.ProjectivePoint.BASE;

export const G1   = bn254.G1.ProjectivePoint.BASE;
export const ZERO = bn254.G1.ProjectivePoint.ZERO;

/** Point addition in G1. */
export const add   = (a: G1Pt, b: G1Pt): G1Pt => a.add(b);

/** Scalar multiplication in G1.  Handles s=0 and negative s via mod. */
export const mul   = (p: G1Pt, s: bigint): G1Pt => {
  const sm = ((s % ORDER) + ORDER) % ORDER;
  if (sm === 0n) return ZERO;
  return p.multiply(sm);
};

/** Additive inverse in G1. */
export const neg   = (p: G1Pt): G1Pt => p.negate();

/** Point equality. */
export const eq    = (a: G1Pt, b: G1Pt): boolean => a.equals(b);

/** True iff p is the identity element. */
export const isZero = (p: G1Pt): boolean => p.equals(ZERO);

/**
 * Canonical string key for a G1 point — used as hash-map key in BSGS.
 * Converts to affine (requires a field inverse, ~5–20 µs per call).
 */
export function ptKey(p: G1Pt): string {
  if (isZero(p)) return '0:0';
  const { x, y } = p.toAffine();
  return `${x.toString(36)};${y.toString(36)}`;
}

/** Random non-zero scalar in Z_n*. Uses noble-curves' secure RNG. */
export function randomScalar(): bigint {
  while (true) {
    const raw = bn254.utils.randomPrivateKey();   // 32 secure bytes
    let s = 0n;
    for (const b of raw) s = (s << 8n) | BigInt(b);
    s = s % ORDER;
    if (s !== 0n) return s;
  }
}
