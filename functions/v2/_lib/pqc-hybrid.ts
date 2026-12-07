/**
 * pqc-hybrid-v1 helpers for detached-signature slots.
 *
 * Profile (rcan-spec docs/crypto/pqc-profile.md): Ed25519 (RFC 8032) plus
 * ML-DSA-65 (FIPS 204, pure mode, empty context), both over the SAME bytes.
 * Both halves are required.
 *
 * Where a record already carries a detached signature slot
 * (`{alg, kid, sig}`, an `Authorization: Signature <value>` header, ...) the
 * slot and its signing input stay exactly as they were. Only the value
 * changes: alg becomes "pqc-hybrid-v1" and the value becomes
 *
 *   pqc-hybrid-v1.<ed25519 sig, base64url no pad>.<ml-dsa sig, base64url no pad>
 *
 * with `pq_kid` (first 8 hex of sha256(raw ML-DSA public key)) next to `kid`.
 *
 * Verification policy (no downgrade):
 *   - hybrid value: both halves must verify, and the signer must have an
 *     ML-DSA public key on record; else reject.
 *   - Ed25519-only value: verifies as legacy (`profile: "ed25519"`), unless
 *     the signer's key on record has an ML-DSA half, in which case it is
 *     rejected. Stripping the ML-DSA half must never turn a hybrid record into
 *     a valid legacy one.
 *
 * ML-DSA comes from @noble/post-quantum (Workers WebCrypto has no ML-DSA).
 * Ed25519 uses WebCrypto.
 */

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const PQC_HYBRID_V1 = "pqc-hybrid-v1";
export const ML_DSA_65_PUB_LEN = 1952;
export const ML_DSA_65_SIG_LEN = 3309;
export const ML_DSA_SEED_LEN = 32;

const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

// ---------------------------------------------------------------- encodings

/** Decode standard or URL-safe base64, padded or not. Throws on junk. */
export function b64AnyToBytes(s: string): Uint8Array {
  const std = s.trim().replace(/-/g, "+").replace(/_/g, "/");
  const pad = std.length % 4 === 0 ? "" : "=".repeat(4 - (std.length % 4));
  const bin = atob(std + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToB64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}

export function bytesToB64Url(b: Uint8Array): string {
  return bytesToB64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Strip PEM framing and whitespace; return DER bytes. */
export function pemToDer(pem: string): Uint8Array {
  const body = pem.replace(/-----(BEGIN|END) PUBLIC KEY-----/g, "").replace(/\s+/g, "");
  return b64AnyToBytes(body);
}

/** pq_kid = first 8 hex chars of sha256(raw ML-DSA-65 public key). */
export async function pqKidOf(mlDsaPub: Uint8Array): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", mlDsaPub));
  return Array.from(h.slice(0, 4), (x) => x.toString(16).padStart(2, "0")).join("");
}

export function encodeHybridDetached(edSig: Uint8Array, mlSig: Uint8Array): string {
  return `${PQC_HYBRID_V1}.${bytesToB64Url(edSig)}.${bytesToB64Url(mlSig)}`;
}

export function isHybridDetached(value: string): boolean {
  return value.startsWith(`${PQC_HYBRID_V1}.`);
}

/** Parse a combined detached value. Returns null when it is not well formed. */
export function parseHybridDetached(value: string): { ed25519: Uint8Array; mlDsa: Uint8Array } | null {
  if (!isHybridDetached(value)) return null;
  const parts = value.slice(PQC_HYBRID_V1.length + 1).split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  try {
    const ed25519 = b64AnyToBytes(parts[0]);
    const mlDsa = b64AnyToBytes(parts[1]);
    if (ed25519.length !== 64 || mlDsa.length !== ML_DSA_65_SIG_LEN) return null;
    return { ed25519, mlDsa };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- ML-DSA keys

/** Parse a 32-byte FIPS 204 seed given as base64 (std or url) or 64 hex chars. */
export function parseMlDsaSeed(raw: string): Uint8Array {
  const s = raw.trim();
  let seed: Uint8Array;
  if (/^[0-9a-fA-F]{64}$/.test(s)) {
    seed = new Uint8Array(32);
    for (let i = 0; i < 32; i++) seed[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  } else {
    seed = b64AnyToBytes(s);
  }
  if (seed.length !== ML_DSA_SEED_LEN) {
    throw new Error(`ML-DSA seed must be ${ML_DSA_SEED_LEN} bytes; got ${seed.length}`);
  }
  return seed;
}

export interface MlDsaKeys {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  pqKid: string;
}

// Key expansion from the seed costs a few ms; isolates are reused, so cache.
const keyCache = new Map<string, Promise<MlDsaKeys>>();

export function mlDsaKeysFromSeed(rawSeed: string): Promise<MlDsaKeys> {
  const cacheKey = rawSeed.trim();
  let p = keyCache.get(cacheKey);
  if (!p) {
    p = (async () => {
      const kp = ml_dsa65.keygen(parseMlDsaSeed(cacheKey));
      return { publicKey: kp.publicKey, secretKey: kp.secretKey, pqKid: await pqKidOf(kp.publicKey) };
    })();
    p.catch(() => keyCache.delete(cacheKey));
    keyCache.set(cacheKey, p);
  }
  return p;
}

export function mlDsaSign(secretKey: Uint8Array, msg: Uint8Array): Uint8Array {
  // @noble/post-quantum 0.5.x argument order: sign(msg, secretKey).
  return ml_dsa65.sign(msg, secretKey);
}

export function mlDsaVerify(publicKey: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  // 0.5.x argument order: verify(sig, msg, publicKey).
  try {
    return ml_dsa65.verify(sig, msg, publicKey);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- Ed25519

export function ed25519RawToSpki(raw: Uint8Array): Uint8Array {
  if (raw.length !== 32) throw new Error(`Ed25519 raw pubkey must be 32 bytes; got ${raw.length}`);
  const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + 32);
  spki.set(ED25519_SPKI_PREFIX, 0);
  spki.set(raw, ED25519_SPKI_PREFIX.length);
  return spki;
}

/** Ed25519 public key as raw 32 bytes or SPKI DER. */
export type Ed25519Pub = { raw: Uint8Array } | { spki: Uint8Array };

export async function ed25519Verify(pub: Ed25519Pub, msg: Uint8Array, sig: Uint8Array): Promise<boolean> {
  try {
    const spki = "raw" in pub ? ed25519RawToSpki(pub.raw) : pub.spki;
    const key = await crypto.subtle.importKey("spki", spki, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, msg);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- verify

export type DetachedProfile = "pqc-hybrid-v1" | "ed25519";

export type DetachedVerifyResult =
  | { ok: true; profile: DetachedProfile }
  | { ok: false; reason: "malformed" | "bad_signature" | "downgrade" | "no_pq_key" | "alg_mismatch"; error: string };

export interface DetachedVerifyInput {
  /** The slot's alg field, when the slot has one. */
  alg?: string;
  /** The slot's signature value: combined hybrid string, or legacy base64(url) Ed25519. */
  value: string;
  /** Exact signing input. */
  msg: Uint8Array;
  ed25519: Ed25519Pub;
  /** Raw ML-DSA-65 public key on record for this signer, if any. */
  mlDsaPub?: Uint8Array | null;
}

/**
 * Verify one detached signature slot under the pqc-hybrid-v1 policy.
 * See the module comment for the rules.
 */
export async function verifyDetached(input: DetachedVerifyInput): Promise<DetachedVerifyResult> {
  const { alg, value, msg, ed25519, mlDsaPub } = input;
  const hybrid = isHybridDetached(value);

  if (alg !== undefined && alg !== PQC_HYBRID_V1 && alg !== "Ed25519") {
    return { ok: false, reason: "alg_mismatch", error: `unsupported alg ${alg}` };
  }
  if (alg === PQC_HYBRID_V1 && !hybrid) {
    return { ok: false, reason: "alg_mismatch", error: "alg is pqc-hybrid-v1 but the value is not a combined hybrid signature" };
  }
  if (alg === "Ed25519" && hybrid) {
    return { ok: false, reason: "alg_mismatch", error: "alg is Ed25519 but the value is a combined hybrid signature" };
  }

  if (hybrid) {
    const parts = parseHybridDetached(value);
    if (!parts) return { ok: false, reason: "malformed", error: "malformed pqc-hybrid-v1 signature" };
    if (!mlDsaPub || mlDsaPub.length !== ML_DSA_65_PUB_LEN) {
      return { ok: false, reason: "no_pq_key", error: "hybrid signature but no ML-DSA-65 public key is on record for this signer" };
    }
    const edOk = await ed25519Verify(ed25519, msg, parts.ed25519);
    const mlOk = mlDsaVerify(mlDsaPub, msg, parts.mlDsa);
    if (!edOk || !mlOk) {
      return { ok: false, reason: "bad_signature", error: `hybrid signature did not verify (ed25519=${edOk}, ml_dsa=${mlOk})` };
    }
    return { ok: true, profile: PQC_HYBRID_V1 };
  }

  // Legacy Ed25519-only value.
  if (mlDsaPub && mlDsaPub.length > 0) {
    return {
      ok: false,
      reason: "downgrade",
      error: "Ed25519-only signature from a signer whose key on record has an ML-DSA-65 half; pqc-hybrid-v1 required",
    };
  }
  let sig: Uint8Array;
  try {
    sig = b64AnyToBytes(value);
  } catch {
    return { ok: false, reason: "malformed", error: "malformed Ed25519 signature" };
  }
  if (sig.length !== 64) return { ok: false, reason: "malformed", error: "malformed Ed25519 signature" };
  const ok = await ed25519Verify(ed25519, msg, sig);
  if (!ok) return { ok: false, reason: "bad_signature", error: "Ed25519 signature did not verify" };
  return { ok: true, profile: "ed25519" };
}

/** Human-facing label for a verified profile. */
export function profileLabel(p: DetachedProfile): string {
  return p === PQC_HYBRID_V1
    ? "signed with ML-DSA-65 (FIPS 204) and Ed25519; both verified"
    : "classical signature only (Ed25519)";
}
