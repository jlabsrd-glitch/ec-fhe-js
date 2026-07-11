/**
 * Homomorphic evaluation — bootstrap-assisted path.
 *
 * All operations: partial-decrypt → rational arithmetic → re-encrypt.
 * No pairing required.  Mirrors ecfhe/evaluate.py Evaluator class.
 */
import { encrypt }                          from './encrypt.js';
import { decrypt }                          from './decrypt.js';
import { addR, subR, mulR, divR, scalarMulR } from './rational.js';
import { BSGSTable }                        from './bsgs.js';
import type { Ciphertext, PublicKey, SecretKey } from './types.js';

export class Evaluator {
  constructor(
    private readonly pk: PublicKey,
    private readonly sk: SecretKey,
    private readonly bsgs: BSGSTable,
  ) {}

  private x(ct: Ciphertext) {
    return decrypt(this.sk, ct, this.bsgs);
  }

  private re(rat: ReturnType<typeof addR>, ct: Ciphertext): Ciphertext {
    return encrypt(this.pk, rat, ct.delta);
  }

  /** Homomorphic addition: enc(a/b) + enc(c/d) = enc((a·d + c·b) / (b·d)) */
  add(ct1: Ciphertext, ct2: Ciphertext): Ciphertext {
    return this.re(addR(this.x(ct1), this.x(ct2)), ct1);
  }

  /** Homomorphic subtraction: enc(x) - enc(y) = enc(x - y) */
  sub(ct1: Ciphertext, ct2: Ciphertext): Ciphertext {
    return this.re(subR(this.x(ct1), this.x(ct2)), ct1);
  }

  /** Homomorphic multiplication: enc(x) * enc(y) = enc(x · y) */
  mul(ct1: Ciphertext, ct2: Ciphertext): Ciphertext {
    const result = mulR(this.x(ct1), this.x(ct2));
    return encrypt(this.pk, result, Math.max(ct1.delta, ct2.delta));
  }

  /** Homomorphic division: enc(x) / enc(y) = enc(x / y)  (y ≠ 0) */
  div(ct1: Ciphertext, ct2: Ciphertext): Ciphertext {
    return this.re(divR(this.x(ct1), this.x(ct2)), ct1);
  }

  /** Multiply ciphertext by a known plaintext integer k. */
  scalarMul(ct: Ciphertext, k: bigint): Ciphertext {
    return this.re(scalarMulR(this.x(ct), k), ct);
  }
}
