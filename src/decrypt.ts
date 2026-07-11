/**
 * EC-FHE Algorithm 11 — Decryption.
 *
 * Recovers (a, b) from ciphertext (C1, C2, C3):
 *   C2 - s·C1 = (a + r·s)·P - s·r·P = a·P  → BSGS → a
 *   C3 - s·C1 = b·P                          → BSGS → b
 */
import { add, neg, mul } from './bn254.js';
import { BSGSTable } from './bsgs.js';
import type { Ciphertext, SecretKey, ERational } from './types.js';

/**
 * Decrypt a ciphertext to an exact rational a/b.
 * Throws if either a or b falls outside the BSGS table's range.
 */
export function decrypt(
  sk: SecretKey,
  ct: Ciphertext,
  bsgs: BSGSTable,
): ERational {
  const sC1 = mul(ct.C1, sk.s);                // s·C1 = r·s·P
  const aP  = add(ct.C2, neg(sC1));            // a·P
  const bP  = add(ct.C3, neg(sC1));            // b·P

  const a = bsgs.solveSigned(aP);
  const b = bsgs.solveSigned(bP);

  if (a === null || b === null) {
    throw new Error(
      `Decryption out of BSGS range (maxValue=${bsgs.maxValue}). ` +
      'Increase bsgsMax when creating the session.',
    );
  }
  if (b === 0n) throw new Error('Decrypted denominator is zero.');

  return { a, b };
}
