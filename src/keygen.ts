/**
 * EC-FHE Algorithm 8 — Key Generation.
 * Private key s ∈ Z_n*, public key Q = s·P.
 */
import { G1, ORDER, mul, randomScalar } from './bn254.js';
import type { KeyPair, PublicKey, SecretKey } from './types.js';

/**
 * Generate a fresh key pair.
 * @param deltaMax  Maximum precision parameter δ (default: ⌊log₁₀(n)⌋ - 16).
 */
export function keygen(deltaMax?: number): KeyPair {
  const log10n = Math.log10(Number(ORDER));  // ≈ 76.3 for BN254
  const dm     = deltaMax ?? Math.max(1, Math.floor(log10n) - 16);

  const s: bigint = randomScalar();
  const Q          = mul(G1, s);

  const pk: PublicKey = { P: G1, Q, n: ORDER, deltaMax: dm };
  const sk: SecretKey = { s };
  return { pk, sk };
}
