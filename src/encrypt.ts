/**
 * EC-FHE Algorithm 9 — Encryption.
 *
 * Given rational a/b and randomness r, produces:
 *   C1 = r·P
 *   C2 = (a + r·s)·P  = a·P + r·Q
 *   C3 = (b + r·s)·P  = b·P + r·Q
 */
import { G1, ORDER, add, mul, randomScalar } from './bn254.js';
import type { Ciphertext, PublicKey, ERational } from './types.js';

/**
 * Encrypt a rational a/b under pk.
 * r is the encryption randomness (generated securely if omitted).
 */
export function encrypt(
  pk: PublicKey,
  rat: ERational,
  delta: number,
  r?: bigint,
): Ciphertext {
  const rr = r ?? randomScalar();

  // Reduce a and b into the scalar field (positive representatives)
  const a = ((rat.a % ORDER) + ORDER) % ORDER;
  const b = ((rat.b % ORDER) + ORDER) % ORDER;

  const C1 = mul(G1, rr);            // r·P
  const rQ = mul(pk.Q, rr);         // r·Q = r·s·P
  const C2 = add(mul(G1, a), rQ);   // a·P + r·Q = (a + r·s)·P
  const C3 = add(mul(G1, b), rQ);   // b·P + r·Q = (b + r·s)·P

  return { C1, C2, C3, delta, mode: 'standard' };
}
