# ec-fhe-js

**Elliptic Curve Fully Homomorphic Encryption** — BN254 G1, pure TypeScript.

Performs arithmetic on *encrypted* integers and rationals without decrypting.  
Built on [`@noble/curves`](https://github.com/paulmillr/noble-curves) (audited, zero-dependency).

---

## Install

```bash
npm install ec-fhe-js
```

---

## Quick start

```ts
import { ECFHESession } from 'ec-fhe-js';

// Create a session (generates keys + BSGS table, ~50 ms one-time)
const sess = ECFHESession.create({ maxValue: 10_000 });

// Encrypt integers
const a = sess.encrypt(42);
const b = sess.encrypt(7);

console.log(sess.decrypt(sess.add(a, b)));       // 49
console.log(sess.decrypt(sess.sub(a, b)));       // 35
console.log(sess.decrypt(sess.mul(a, b)));       // 294
console.log(sess.decrypt(sess.div(a, b)));       // 6
console.log(sess.decrypt(sess.scalarMul(a, 3))); // 126

// Encrypt real numbers (delta = decimal digits of precision)
const pi  = sess.encryptReal(3.14159, { delta: 4 });
const two = sess.encrypt(2);
console.log(sess.decryptReal(sess.mul(pi, two))); // ≈ 6.2832
```

---

## API

### `ECFHESession.create(opts?)`

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `maxValue` | `number` | `10_000` | Max absolute value after all operations |
| `delta` | `number` | `0` | Default decimal precision for `encryptReal` |
| `bsgsMax` | `number` | auto | Override BSGS table upper bound |
| `deltaMax` | `number` | auto (≈60) | Max allowed precision in key pair |

> **Note:** `maxValue` must cover the *largest value that can appear after evaluation*.  
> For `mul(enc(a), enc(b))`, you need `maxValue ≥ a * b`.

### Session methods

| Method | Description |
|--------|-------------|
| `encrypt(x)` | Encrypt integer `x` |
| `encryptReal(x, {delta?})` | Encrypt real number with `delta` decimal digits |
| `decrypt(ct)` | Decrypt to `number` |
| `decryptReal(ct)` | Alias for `decrypt` |
| `add(ct1, ct2)` | `enc(x) + enc(y)` |
| `sub(ct1, ct2)` | `enc(x) - enc(y)` |
| `mul(ct1, ct2)` | `enc(x) * enc(y)` |
| `div(ct1, ct2)` | `enc(x) / enc(y)` |
| `scalarMul(ct, k)` | `enc(x) * k` (k is plaintext integer) |
| `exportSecretKey()` | 64-char hex secret key |

---

## How it works

EC-FHE encodes a rational `a/b` as three BN254 G1 curve points:

```
C1 = r·P
C2 = (a + r·s)·P    ← numerator slot
C3 = (b + r·s)·P    ← denominator slot
```

where `P` is the BN254 generator, `s` is the private key, and `r` is fresh randomness.

All homomorphic operations use **bootstrap-assisted** evaluation:  
partial-decrypt → rational arithmetic → re-encrypt.  
This requires the secret key at evaluation time (trusted evaluator model).

---

## Range guide

| Workload | Recommended `maxValue` | BSGS build time |
|----------|----------------------|-----------------|
| Small integers (0–100) | 10_000 | < 1 ms |
| Medium (0–1 000) | 1_000_000 | < 20 ms |
| Real numbers δ=2 | maxInt × 100 | varies |
| After multiplication | max(a) × max(b) | varies |

---

## Limitations

- **Trusted evaluator**: the secret key is needed for all operations (bootstrap-assisted mode).  
  For a blind-evaluation variant, pairing-based `ct_native` mode is planned.
- **Performance**: each operation requires two EC discrete-log solves (BSGS).  
  Expect ~10–100 ms per operation depending on `maxValue` and hardware.
- **Plaintext range**: values outside `[-maxValue, maxValue]` cause a `"Decryption out of BSGS range"` error.

---

## License

MIT
