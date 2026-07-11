/**
 * ec-fhe-js — Elliptic Curve Fully Homomorphic Encryption
 *
 * BN254 G1, bootstrap-assisted: add / sub / mul / div on encrypted integers
 * and fixed-precision rationals.  No pairing required.
 *
 * @example
 * ```ts
 * import { ECFHESession } from 'ec-fhe-js';
 *
 * const sess = ECFHESession.create({ maxValue: 10_000 });
 * const a = sess.encrypt(42);
 * const b = sess.encrypt(7);
 *
 * console.log(sess.decrypt(sess.add(a, b)));  // 49
 * console.log(sess.decrypt(sess.sub(a, b)));  // 35
 * console.log(sess.decrypt(sess.mul(a, b)));  // 294
 * console.log(sess.decrypt(sess.div(a, b)));  // 6
 *
 * const pi = sess.encryptReal(3.14159, { delta: 4 });
 * const two = sess.encrypt(2);
 * console.log(sess.decryptReal(sess.mul(pi, two)));  // ≈ 6.2832
 * ```
 */

export { ECFHESession }                    from './session.js';
export { BSGSTable }                       from './bsgs.js';
export { keygen }                          from './keygen.js';
export { encrypt }                         from './encrypt.js';
export { decrypt }                         from './decrypt.js';
export { Evaluator }                       from './evaluate.js';
export type { Ciphertext, PublicKey, SecretKey, KeyPair, ERational } from './types.js';
export type { SessionOptions }             from './session.js';
