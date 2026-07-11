"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  BSGSTable: () => BSGSTable,
  ECFHESession: () => ECFHESession,
  Evaluator: () => Evaluator,
  decrypt: () => decrypt,
  encrypt: () => encrypt,
  keygen: () => keygen
});
module.exports = __toCommonJS(index_exports);

// src/bn254.ts
var import_bn254 = require("@noble/curves/bn254");
var ORDER = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
var G1 = import_bn254.bn254.G1.ProjectivePoint.BASE;
var ZERO = import_bn254.bn254.G1.ProjectivePoint.ZERO;
var add = (a, b) => a.add(b);
var mul = (p, s) => {
  const sm = (s % ORDER + ORDER) % ORDER;
  if (sm === 0n) return ZERO;
  return p.multiply(sm);
};
var neg = (p) => p.negate();
var isZero = (p) => p.equals(ZERO);
function ptKey(p) {
  if (isZero(p)) return "0:0";
  const { x, y } = p.toAffine();
  return `${x.toString(36)};${y.toString(36)}`;
}
function randomScalar() {
  while (true) {
    const raw = import_bn254.bn254.utils.randomPrivateKey();
    let s = 0n;
    for (const b of raw) s = s << 8n | BigInt(b);
    s = s % ORDER;
    if (s !== 0n) return s;
  }
}

// src/keygen.ts
function keygen(deltaMax) {
  const log10n = Math.log10(Number(ORDER));
  const dm = deltaMax ?? Math.max(1, Math.floor(log10n) - 16);
  const s = randomScalar();
  const Q = mul(G1, s);
  const pk = { P: G1, Q, n: ORDER, deltaMax: dm };
  const sk = { s };
  return { pk, sk };
}

// src/encrypt.ts
function encrypt(pk, rat, delta, r) {
  const rr = r ?? randomScalar();
  const a = (rat.a % ORDER + ORDER) % ORDER;
  const b = (rat.b % ORDER + ORDER) % ORDER;
  const C1 = mul(G1, rr);
  const rQ = mul(pk.Q, rr);
  const C2 = add(mul(G1, a), rQ);
  const C3 = add(mul(G1, b), rQ);
  return { C1, C2, C3, delta, mode: "standard" };
}

// src/decrypt.ts
function decrypt(sk, ct, bsgs) {
  const sC1 = mul(ct.C1, sk.s);
  const aP = add(ct.C2, neg(sC1));
  const bP = add(ct.C3, neg(sC1));
  const a = bsgs.solveSigned(aP);
  const b = bsgs.solveSigned(bP);
  if (a === null || b === null) {
    throw new Error(
      `Decryption out of BSGS range (maxValue=${bsgs.maxValue}). Increase bsgsMax when creating the session.`
    );
  }
  if (b === 0n) throw new Error("Decrypted denominator is zero.");
  return { a, b };
}

// src/bsgs.ts
var BSGSTable = class {
  constructor(maxValue) {
    this.maxValue = maxValue;
    if (maxValue < 0n) throw new Error("maxValue must be \u2265 0");
    this.m = BigInt(Math.ceil(Math.sqrt(Number(maxValue)))) + 1n;
    this.table = /* @__PURE__ */ new Map();
    let cur = ZERO;
    for (let i = 0n; i <= this.m; i++) {
      this.table.set(ptKey(cur), i);
      cur = add(cur, G1);
    }
    this.negMP = neg(mul(G1, this.m));
  }
  maxValue;
  m;
  table;
  negMP;
  /** Solve k·P = R for k ∈ [0, maxValue].  Returns null if not found. */
  solve(R) {
    if (isZero(R)) return 0n;
    let cur = R;
    for (let j = 0n; j <= this.m; j++) {
      const kLow = this.table.get(ptKey(cur));
      if (kLow !== void 0) {
        const k = j * this.m + kLow;
        if (k >= 0n && k <= this.maxValue) return k;
      }
      cur = add(cur, this.negMP);
    }
    return null;
  }
  /**
   * Solve k·P = R for k ∈ [-maxValue, maxValue].
   * Tries positive range first; on miss negates R and tries negative range.
   */
  solveSigned(R) {
    const k = this.solve(R);
    if (k !== null) return k;
    const kNeg = this.solve(neg(R));
    if (kNeg !== null) return -kNeg;
    return null;
  }
};

// src/rational.ts
function gcd(a, b) {
  a = a < 0n ? -a : a;
  b = b < 0n ? -b : b;
  while (b) {
    [a, b] = [b, a % b];
  }
  return a === 0n ? 1n : a;
}
function canonical(r) {
  if (r.b === 0n) throw new Error("zero denominator");
  const g = gcd(r.a < 0n ? -r.a : r.a, r.b < 0n ? -r.b : r.b);
  let a = r.a / g;
  let b = r.b / g;
  if (b < 0n) {
    a = -a;
    b = -b;
  }
  return { a, b };
}
function addR(r1, r2) {
  return canonical({ a: r1.a * r2.b + r2.a * r1.b, b: r1.b * r2.b });
}
function subR(r1, r2) {
  return canonical({ a: r1.a * r2.b - r2.a * r1.b, b: r1.b * r2.b });
}
function mulR(r1, r2) {
  return canonical({ a: r1.a * r2.a, b: r1.b * r2.b });
}
function divR(r1, r2) {
  if (r2.a === 0n) throw new Error("homomorphic division by zero");
  return canonical({ a: r1.a * r2.b, b: r1.b * r2.a });
}
function scalarMulR(r, k) {
  return canonical({ a: r.a * k, b: r.b });
}
function floatToRational(x, delta) {
  const scale = BigInt(Math.round(Math.pow(10, delta)));
  const a = BigInt(Math.round(x * Number(scale)));
  return canonical({ a, b: scale });
}
function intToRational(x) {
  return { a: BigInt(Math.round(x)), b: 1n };
}

// src/evaluate.ts
var Evaluator = class {
  constructor(pk, sk, bsgs) {
    this.pk = pk;
    this.sk = sk;
    this.bsgs = bsgs;
  }
  pk;
  sk;
  bsgs;
  x(ct) {
    return decrypt(this.sk, ct, this.bsgs);
  }
  re(rat, ct) {
    return encrypt(this.pk, rat, ct.delta);
  }
  /** Homomorphic addition: enc(a/b) + enc(c/d) = enc((a·d + c·b) / (b·d)) */
  add(ct1, ct2) {
    return this.re(addR(this.x(ct1), this.x(ct2)), ct1);
  }
  /** Homomorphic subtraction: enc(x) - enc(y) = enc(x - y) */
  sub(ct1, ct2) {
    return this.re(subR(this.x(ct1), this.x(ct2)), ct1);
  }
  /** Homomorphic multiplication: enc(x) * enc(y) = enc(x · y) */
  mul(ct1, ct2) {
    const result = mulR(this.x(ct1), this.x(ct2));
    return encrypt(this.pk, result, Math.max(ct1.delta, ct2.delta));
  }
  /** Homomorphic division: enc(x) / enc(y) = enc(x / y)  (y ≠ 0) */
  div(ct1, ct2) {
    return this.re(divR(this.x(ct1), this.x(ct2)), ct1);
  }
  /** Multiply ciphertext by a known plaintext integer k. */
  scalarMul(ct, k) {
    return this.re(scalarMulR(this.x(ct), k), ct);
  }
};

// src/session.ts
var ECFHESession = class _ECFHESession {
  /** Default δ for encryptReal(). */
  delta;
  kp;
  bsgs;
  ev;
  constructor(kp, bsgs, delta) {
    this.kp = kp;
    this.bsgs = bsgs;
    this.delta = delta;
    this.ev = new Evaluator(kp.pk, kp.sk, bsgs);
  }
  /**
   * Create a new EC-FHE session.
   *
   * Building the BSGS table takes O(√bsgsMax) G1 additions.
   * For bsgsMax ≤ 1_000_000 this is < 100 ms on modern hardware.
   */
  static create(opts = {}) {
    const {
      maxValue = 1e4,
      delta = 0,
      deltaMax
    } = opts;
    const bsgsMax = BigInt(
      opts.bsgsMax ?? Math.max(maxValue, maxValue * Math.max(1, 10 ** delta))
    );
    const kp = keygen(deltaMax);
    const bsgs = new BSGSTable(bsgsMax);
    return new _ECFHESession(kp, bsgs, delta);
  }
  // ── Encryption ────────────────────────────────────────────────────────
  /** Encrypt an integer. */
  encrypt(x) {
    if (!Number.isInteger(x)) throw new Error("Use encryptReal() for decimals.");
    return encrypt(this.kp.pk, intToRational(x), Math.max(1, this.delta));
  }
  /**
   * Encrypt a real number with δ decimal digits of precision.
   * Stores as ⌊x·10^δ⌋ / 10^δ.
   */
  encryptReal(x, opts = {}) {
    const d = opts.delta ?? this.delta ?? 2;
    return encrypt(this.kp.pk, floatToRational(x, d), d);
  }
  // ── Decryption ────────────────────────────────────────────────────────
  /** Decrypt a ciphertext to a JavaScript number. */
  decrypt(ct) {
    const { a, b } = decrypt(this.kp.sk, ct, this.bsgs);
    return Number(a) / Number(b);
  }
  /** Alias for decrypt() — mirrors Python decryptReal(). */
  decryptReal(ct) {
    return this.decrypt(ct);
  }
  // ── Homomorphic operations ────────────────────────────────────────────
  /** enc(x) + enc(y) = enc(x + y) */
  add(ct1, ct2) {
    return this.ev.add(ct1, ct2);
  }
  /** enc(x) - enc(y) = enc(x - y) */
  sub(ct1, ct2) {
    return this.ev.sub(ct1, ct2);
  }
  /** enc(x) * enc(y) = enc(x · y) */
  mul(ct1, ct2) {
    return this.ev.mul(ct1, ct2);
  }
  /** enc(x) / enc(y) = enc(x / y)  —  throws if y decrypts to 0 */
  div(ct1, ct2) {
    return this.ev.div(ct1, ct2);
  }
  /** enc(x) * k  where k is a known plaintext integer */
  scalarMul(ct, k) {
    return this.ev.scalarMul(ct, BigInt(k));
  }
  // ── Key export ────────────────────────────────────────────────────────
  /** Export the secret key scalar as hex (for serialisation). */
  exportSecretKey() {
    return this.kp.sk.s.toString(16).padStart(64, "0");
  }
};
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  BSGSTable,
  ECFHESession,
  Evaluator,
  decrypt,
  encrypt,
  keygen
});
//# sourceMappingURL=index.cjs.map