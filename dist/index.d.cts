import { bn254 } from '@noble/curves/bn254';

type G1Pt = typeof bn254.G1.ProjectivePoint.BASE;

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
interface Ciphertext {
    readonly C1: G1Pt;
    readonly C2: G1Pt;
    readonly C3: G1Pt;
    readonly delta: number;
    readonly mode: string;
}
/** EC-FHE public key: pk = (P, Q, n, δ_max). */
interface PublicKey {
    readonly P: G1Pt;
    readonly Q: G1Pt;
    readonly n: bigint;
    readonly deltaMax: number;
}
/** EC-FHE secret key: sk = s. */
interface SecretKey {
    readonly s: bigint;
}
interface KeyPair {
    readonly pk: PublicKey;
    readonly sk: SecretKey;
}
/** Internal rational representation a/b (integers, both stored as bigint). */
interface ERational {
    a: bigint;
    b: bigint;
}

interface SessionOptions {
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
declare class ECFHESession {
    /** Default δ for encryptReal(). */
    readonly delta: number;
    private readonly kp;
    private readonly bsgs;
    private readonly ev;
    private constructor();
    /**
     * Create a new EC-FHE session.
     *
     * Building the BSGS table takes O(√bsgsMax) G1 additions.
     * For bsgsMax ≤ 1_000_000 this is < 100 ms on modern hardware.
     */
    static create(opts?: SessionOptions): ECFHESession;
    /** Encrypt an integer. */
    encrypt(x: number): Ciphertext;
    /**
     * Encrypt a real number with δ decimal digits of precision.
     * Stores as ⌊x·10^δ⌋ / 10^δ.
     */
    encryptReal(x: number, opts?: {
        delta?: number;
    }): Ciphertext;
    /** Decrypt a ciphertext to a JavaScript number. */
    decrypt(ct: Ciphertext): number;
    /** Alias for decrypt() — mirrors Python decryptReal(). */
    decryptReal(ct: Ciphertext): number;
    /** enc(x) + enc(y) = enc(x + y) */
    add(ct1: Ciphertext, ct2: Ciphertext): Ciphertext;
    /** enc(x) - enc(y) = enc(x - y) */
    sub(ct1: Ciphertext, ct2: Ciphertext): Ciphertext;
    /** enc(x) * enc(y) = enc(x · y) */
    mul(ct1: Ciphertext, ct2: Ciphertext): Ciphertext;
    /** enc(x) / enc(y) = enc(x / y)  —  throws if y decrypts to 0 */
    div(ct1: Ciphertext, ct2: Ciphertext): Ciphertext;
    /** enc(x) * k  where k is a known plaintext integer */
    scalarMul(ct: Ciphertext, k: number): Ciphertext;
    /** Export the secret key scalar as hex (for serialisation). */
    exportSecretKey(): string;
}

declare class BSGSTable {
    readonly maxValue: bigint;
    private readonly m;
    private readonly table;
    private readonly negMP;
    constructor(maxValue: bigint);
    /** Solve k·P = R for k ∈ [0, maxValue].  Returns null if not found. */
    solve(R: G1Pt): bigint | null;
    /**
     * Solve k·P = R for k ∈ [-maxValue, maxValue].
     * Tries positive range first; on miss negates R and tries negative range.
     */
    solveSigned(R: G1Pt): bigint | null;
}

/**
 * Generate a fresh key pair.
 * @param deltaMax  Maximum precision parameter δ (default: ⌊log₁₀(n)⌋ - 16).
 */
declare function keygen(deltaMax?: number): KeyPair;

/**
 * Encrypt a rational a/b under pk.
 * r is the encryption randomness (generated securely if omitted).
 */
declare function encrypt(pk: PublicKey, rat: ERational, delta: number, r?: bigint): Ciphertext;

/**
 * Decrypt a ciphertext to an exact rational a/b.
 * Throws if either a or b falls outside the BSGS table's range.
 */
declare function decrypt(sk: SecretKey, ct: Ciphertext, bsgs: BSGSTable): ERational;

declare class Evaluator {
    private readonly pk;
    private readonly sk;
    private readonly bsgs;
    constructor(pk: PublicKey, sk: SecretKey, bsgs: BSGSTable);
    private x;
    private re;
    /** Homomorphic addition: enc(a/b) + enc(c/d) = enc((a·d + c·b) / (b·d)) */
    add(ct1: Ciphertext, ct2: Ciphertext): Ciphertext;
    /** Homomorphic subtraction: enc(x) - enc(y) = enc(x - y) */
    sub(ct1: Ciphertext, ct2: Ciphertext): Ciphertext;
    /** Homomorphic multiplication: enc(x) * enc(y) = enc(x · y) */
    mul(ct1: Ciphertext, ct2: Ciphertext): Ciphertext;
    /** Homomorphic division: enc(x) / enc(y) = enc(x / y)  (y ≠ 0) */
    div(ct1: Ciphertext, ct2: Ciphertext): Ciphertext;
    /** Multiply ciphertext by a known plaintext integer k. */
    scalarMul(ct: Ciphertext, k: bigint): Ciphertext;
}

export { BSGSTable, type Ciphertext, ECFHESession, type ERational, Evaluator, type KeyPair, type PublicKey, type SecretKey, type SessionOptions, decrypt, encrypt, keygen };
