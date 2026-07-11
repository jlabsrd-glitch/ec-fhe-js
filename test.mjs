/**
 * Basic smoke test — runs directly with: node test.mjs
 */
import { ECFHESession } from './dist/index.js';

console.log('Creating session (maxValue=500, delta=2)...');
const t0 = Date.now();
const sess = ECFHESession.create({ maxValue: 500, delta: 2 });
console.log(`  Session ready in ${Date.now() - t0} ms`);

// ── Integer operations ──────────────────────────────────────────────────
const a = sess.encrypt(42);
const b = sess.encrypt(7);

const t1 = Date.now();
const ra = sess.decrypt(sess.add(a, b));
const rs = sess.decrypt(sess.sub(a, b));
const rm = sess.decrypt(sess.mul(a, b));
const rd = sess.decrypt(sess.div(a, b));
const rk = sess.decrypt(sess.scalarMul(a, 3));
const t2 = Date.now();

console.log('\nInteger operations:');
console.log(`  add(42, 7) = ${ra}  (expected 49)   ${ra === 49 ? '✓' : '✗'}`);
console.log(`  sub(42, 7) = ${rs}  (expected 35)   ${rs === 35 ? '✓' : '✗'}`);
console.log(`  mul(42, 7) = ${rm}  (expected 294)  ${rm === 294 ? '✓' : '✗'}`);
console.log(`  div(42, 7) = ${rd}  (expected 6)    ${rd === 6 ? '✓' : '✗'}`);
console.log(`  scalarMul(42, 3) = ${rk} (expected 126) ${rk === 126 ? '✓' : '✗'}`);
console.log(`  5 ops in ${t2 - t1} ms`);

// ── Real number operations ──────────────────────────────────────────────
const pi  = sess.encryptReal(3.14, { delta: 2 });
const two = sess.encrypt(2);

const r2pi   = sess.decryptReal(sess.mul(pi, two));
const pipi   = sess.decryptReal(sess.mul(pi, pi));
const t3     = Date.now();

console.log('\nReal number operations (delta=2, precision=0.01):');
console.log(`  3.14 × 2   = ${r2pi.toFixed(4)}  (expected 6.28)   ${Math.abs(r2pi - 6.28) < 0.01 ? '✓' : '✗'}`);
console.log(`  3.14 × 3.14 = ${pipi.toFixed(4)} (expected 9.8596) ${Math.abs(pipi - 9.8596) < 0.02 ? '✓' : '✗'}`);
console.log(`  2 real ops in ${t3 - t2} ms`);

// ── Negative numbers ────────────────────────────────────────────────────
const neg3 = sess.encrypt(-3);
const rn = sess.decrypt(sess.add(a, neg3));  // 42 + (-3) = 39
console.log('\nNegative:');
console.log(`  add(42, -3) = ${rn} (expected 39) ${rn === 39 ? '✓' : '✗'}`);

console.log('\nAll tests done.');
