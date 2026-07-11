import type { G1Pt } from './bn254.js';

/**
 * An EC-FHE ciphertext: (C1, C2, C3, δ).
 *
 * Encrypts the rational a/b where:
 *   C1 = r·P
 *   C2 = (a + r·s)·P   ← numerator slot
 *   C3 = (b + r·s)·P   ← denominator slot
 *
 * Do not modify the internals; pass the object to session methods.
 */
export interface Ciphertext {
  readonly C1: G1Pt;
  readonly C2: G1Pt;
  readonly C3: G1Pt;
  readonly delta: number;
  readonly mode: string;
}

/** EC-FHE public key: pk = (P, Q, n, δ_max). */
export interface PublicKey {
  readonly P: G1Pt;   // generator
  readonly Q: G1Pt;   // s·P
  readonly n: bigint; // group order
  readonly deltaMax: number;
}

/** EC-FHE secret key: sk = s. */
export interface SecretKey {
  readonly s: bigint;
}

export interface KeyPair {
  readonly pk: PublicKey;
  readonly sk: SecretKey;
}

/** Internal rational representation a/b (integers, both stored as bigint). */
export interface ERational {
  a: bigint;
  b: bigint;
}
