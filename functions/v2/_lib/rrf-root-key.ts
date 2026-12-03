/**
 * The RRF root signing identity: one Ed25519 key plus one ML-DSA-65 key
 * (pqc-hybrid-v1).
 *
 * Ed25519 half (unchanged):
 *   private: env.RRF_ROOT_PRIVKEY (base64 PKCS8 DER, Pages secret);
 *            legacy KV rrf:root:privkey when the secret is unset
 *   public:  KV rrf:root:pubkey (PEM), env.RRF_ROOT_PUBKEY fallback (base64 DER)
 *
 * ML-DSA-65 half (new):
 *   private: env.RRF_ROOT_MLDSA_SEED, the 32-byte FIPS 204 seed as base64 or
 *            64 hex chars (Pages secret). The public key is derived from it,
 *            so the registry publishes an ML-DSA root key exactly when it can
 *            sign with one.
 *   env.RRF_ROOT_MLDSA_SINCE: ISO-8601 time from which every root log entry
 *            is hybrid-signed. Verifiers reject an Ed25519-only root
 *            signature on an entry logged at or after this time.
 */

import { mlDsaKeysFromSeed, type MlDsaKeys } from "./pqc-hybrid.js";

export const RRF_ROOT_KID = "rrf-root";

export interface RrfRootEnv {
  RRF_KV: KVNamespace;
  RRF_ROOT_PRIVKEY?: string;
  RRF_ROOT_PUBKEY?: string;
  RRF_ROOT_MLDSA_SEED?: string;
  RRF_ROOT_MLDSA_SINCE?: string;
}

/** Root Ed25519 public key PEM from KV (preferred) or env fallback. */
export async function getRootEd25519Pem(env: Pick<RrfRootEnv, "RRF_KV" | "RRF_ROOT_PUBKEY">): Promise<string | null> {
  const fromKv = await env.RRF_KV.get("rrf:root:pubkey", "text");
  if (fromKv) return fromKv;
  if (env.RRF_ROOT_PUBKEY) {
    const b64 = env.RRF_ROOT_PUBKEY.trim();
    return `-----BEGIN PUBLIC KEY-----\n${b64}\n-----END PUBLIC KEY-----\n`;
  }
  return null;
}

/** Root ML-DSA-65 keys, or null when RRF_ROOT_MLDSA_SEED is unset or blank. */
export async function getRootMlDsa(env: Pick<RrfRootEnv, "RRF_ROOT_MLDSA_SEED">): Promise<MlDsaKeys | null> {
  const seed = env.RRF_ROOT_MLDSA_SEED?.trim();
  if (!seed) return null;
  return mlDsaKeysFromSeed(seed);
}

/** Hybrid-since cutover, or null when unset or unparseable. */
export function getRootHybridSince(env: Pick<RrfRootEnv, "RRF_ROOT_MLDSA_SINCE">): string | null {
  const s = env.RRF_ROOT_MLDSA_SINCE?.trim();
  if (!s || Number.isNaN(Date.parse(s))) return null;
  return new Date(s).toISOString();
}
