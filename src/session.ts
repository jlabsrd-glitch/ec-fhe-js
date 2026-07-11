/**
 * ECFHESession — high-level API mirroring the Python ECFHESession.
 *
 * Usage:
 *   const sess = ECFHESession.create({ maxValue: 10_000 });
 *   const a = sess.encrypt(42);
 *   const b = sess.encrypt(7);
 *   sess.decrypt(sess.add(a, b));   // 49
 *   sess.decrypt(sess.mul(a, b));   // 294
 *   sess.decryptReal(sess.add(
 *     sess.encryptReal(3.14, { delta: 2 }),
 *     sess.encryptReal(2.00, { delta: 2 }),
 *   ));  // 5.14
 */
import { keygen }                                   from './keygen.js';
import { encrypt }                                  from './encrypt.js';
import { decrypt }                                  from './decrypt.js';
import { BSGSTable }                                from './bsgs.js';
import { Evaluator }                                from './evaluate.js';
import { floatToRational, intToRational, canonical } from './rational.js';
import type { Ciphertext, KeyPair }                 from './types.js';

export interface SessionOptions {
  /**
   * Maximum absolute integer value that can appear in any ciphertext
   * (before or after evaluation).  Determines the BSGS table size.
   *
   * For integer-only workloads after mul: must cover the product.
   * Example: maxValue=10_000 lets you mul two ≤100 values safely.
   *
   * Default: 10_000.
   */
  maxValue?: number;

  /**
   * Default precision parameter δ for encryptReal().
   * encryptReal(x) stores x as ⌊x·10^δ⌋ / 10^δ.
   * Default: 0  (integer mode).
   */
  delta?: number;

  /**
   * Override the BSGS table upper bound directly.
   * Use when you need a tighter or wider range than maxValue implies.
   */
  bsgsMax?: number;

  /** Maximum allowed δ_max for the key pair.  Default: auto (≈60). */
  deltaMax?: number;
}

export class ECFHESession {
  /** Default δ for encryptReal(). */
  readonly delta: number;

  private readonly kp: KeyPair;
  private readonly bsgs: BSGSTable;
  private readonly ev: Evaluator;

  private constructor(kp: KeyPair, bsgs: BSGSTable, delta: number) {
    this.kp    = kp;
    this.bsgs  = bsgs;
    this.delta = delta;
    this.ev    = new Evaluator(kp.pk, kp.sk, bsgs);
  }

  /**
   * Create a new EC-FHE session.
   *
   * Building the BSGS table takes O(√bsgsMax) G1 additions.
   * For bsgsMax ≤ 1_000_000 this is < 100 ms on modern hardware.
   */
  static create(opts: SessionOptions = {}): ECFHESession {
    const {
      maxValue = 10_000,
      delta    = 0,
      deltaMax,
    } = opts;

    // bsgsMax must cover numerators/denominators after all operations.
    // For real-number workloads the denominator is 10^delta.
    const bsgsMax = BigInt(
      opts.bsgsMax ??
      Math.max(maxValue, maxValue * Math.max(1, 10 ** delta)),
    );

    const kp   = keygen(deltaMax);
    const bsgs = new BSGSTable(bsgsMax);
    return new ECFHESession(kp, bsgs, delta);
  }

  // ── Encryption ────────────────────────────────────────────────────────

  /** Encrypt an integer. */
  encrypt(x: number): Ciphertext {
    if (!Number.isInteger(x)) throw new Error('Use encryptReal() for decimals.');
    return encrypt(this.kp.pk, intToRational(x), Math.max(1, this.delta));
  }

  /**
   * Encrypt a real number with δ decimal digits of precision.
   * Stores as ⌊x·10^δ⌋ / 10^δ.
   */
  encryptReal(x: number, opts: { delta?: number } = {}): Ciphertext {
    const d = opts.delta ?? this.delta ?? 2;
    return encrypt(this.kp.pk, floatToRational(x, d), d);
  }

  // ── Decryption ────────────────────────────────────────────────────────

  /** Decrypt a ciphertext to a JavaScript number. */
  decrypt(ct: Ciphertext): number {
    const { a, b } = decrypt(this.kp.sk, ct, this.bsgs);
    return Number(a) / Number(b);
  }

  /** Alias for decrypt() — mirrors Python decryptReal(). */
  decryptReal(ct: Ciphertext): number {
    return this.decrypt(ct);
  }

  // ── Homomorphic operations ────────────────────────────────────────────

  /** enc(x) + enc(y) = enc(x + y) */
  add(ct1: Ciphertext, ct2: Ciphertext): Ciphertext {
    return this.ev.add(ct1, ct2);
  }

  /** enc(x) - enc(y) = enc(x - y) */
  sub(ct1: Ciphertext, ct2: Ciphertext): Ciphertext {
    return this.ev.sub(ct1, ct2);
  }

  /** enc(x) * enc(y) = enc(x · y) */
  mul(ct1: Ciphertext, ct2: Ciphertext): Ciphertext {
    return this.ev.mul(ct1, ct2);
  }

  /** enc(x) / enc(y) = enc(x / y)  —  throws if y decrypts to 0 */
  div(ct1: Ciphertext, ct2: Ciphertext): Ciphertext {
    return this.ev.div(ct1, ct2);
  }

  /** enc(x) * k  where k is a known plaintext integer */
  scalarMul(ct: Ciphertext, k: number): Ciphertext {
    return this.ev.scalarMul(ct, BigInt(k));
  }

  // ── Key export ────────────────────────────────────────────────────────

  /** Export the secret key scalar as hex (for serialisation). */
  exportSecretKey(): string {
    return this.kp.sk.s.toString(16).padStart(64, '0');
  }
}
