/**
 * Sign a transparency-log entry with the RRF root key.
 *
 * Signing input (unchanged): canonicalJson(entry). The entry shape MUST match
 * what the proof endpoints return.
 *
 * Profile:
 *   RRF_ROOT_MLDSA_SEED set   -> pqc-hybrid-v1: Ed25519 + ML-DSA-65 over the
 *                                same bytes. The slot keeps its shape
 *                                ({kid, alg, sig}); alg is "pqc-hybrid-v1",
 *                                sig is the combined string
 *                                pqc-hybrid-v1.<ed25519 b64url>.<ml-dsa b64url>,
 *                                and pq_kid names the root ML-DSA key.
 *   RRF_ROOT_MLDSA_SEED unset -> Ed25519 only, as before (sig is standard
 *                                base64). The slot carries `note` saying the
 *                                entry has a classical signature only, so the
 *                                response and the stored entry both say so.
 *                                This is a rollout state, not a failure.
 *
 * Ed25519 private key, in order of preference:
 *   env.RRF_ROOT_PRIVKEY  -> base64 PKCS8 DER, a Pages secret
 *   rrf:root:privkey (KV) -> legacy location, read only when the secret is unset.
 *
 * Public keys: /.well-known/rrf-root-pubkey.pem (Ed25519),
 * /.well-known/rrf-root-mldsa-pubkey.json (ML-DSA-65), /v2/keys/rrf-root (both).
 *
 * Entries already in the log keep their Ed25519-only signatures. They cannot
 * be re-signed retroactively without changing what was logged when; verifiers
 * treat them as classical-only (see verifyRrfLogSignature).
 */

import { canonicalJson } from "rcan-ts";
import { encodeHybridDetached, mlDsaSign, pemToDer, profileLabel, verifyDetached, type DetachedProfile } from "./pqc-hybrid.js";
import { RRF_ROOT_KID, getRootMlDsa, type RrfRootEnv } from "./rrf-root-key.js";

export const CLASSICAL_ONLY_NOTE =
  "classical signature only (Ed25519): RRF_ROOT_MLDSA_SEED is not configured";

export type RrfLogSignature =
  | { kid: "rrf-root"; alg: "pqc-hybrid-v1"; sig: string; pq_kid: string }
  | { kid: "rrf-root"; alg: "Ed25519"; sig: string; note?: string };

export async function signLogEntry(
  env: Pick<RrfRootEnv, "RRF_KV" | "RRF_ROOT_PRIVKEY" | "RRF_ROOT_MLDSA_SEED">,
  entry: Record<string, unknown>,
): Promise<RrfLogSignature> {
  const privB64 = env.RRF_ROOT_PRIVKEY?.trim() || await env.RRF_KV.get("rrf:root:privkey", "text");
  if (!privB64) {
    throw new Error("RRF root privkey not configured: set the RRF_ROOT_PRIVKEY secret (legacy: rrf:root:privkey in KV)");
  }

  const privBytes = Uint8Array.from(atob(privB64.trim()), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey(
    "pkcs8", privBytes, { name: "Ed25519" }, false, ["sign"],
  );

  const canon = canonicalJson(entry);
  const edSig = new Uint8Array(await crypto.subtle.sign("Ed25519", key, canon));

  const ml = await getRootMlDsa(env);
  if (!ml) {
    const sig = btoa(String.fromCharCode(...edSig));
    return { kid: RRF_ROOT_KID, alg: "Ed25519", sig, note: CLASSICAL_ONLY_NOTE };
  }

  const mlSig = mlDsaSign(ml.secretKey, canon);
  return {
    kid: RRF_ROOT_KID,
    alg: "pqc-hybrid-v1",
    sig: encodeHybridDetached(edSig, mlSig),
    pq_kid: ml.pqKid,
  };
}

/**
 * Response metadata for a fresh log signature, so callers see which profile
 * their entry got without parsing the stored entry.
 */
export function logSignatureMeta(sig: RrfLogSignature): { rrf_log_signature_alg: string; rrf_log_signature_note?: string } {
  if (sig.alg === "Ed25519") {
    return { rrf_log_signature_alg: "Ed25519", ...(sig.note ? { rrf_log_signature_note: sig.note } : {}) };
  }
  return { rrf_log_signature_alg: sig.alg };
}

export interface RootVerifyKeys {
  /** Root Ed25519 public key, PEM. */
  ed25519Pem: string;
  /** Root ML-DSA-65 public key (raw), when one is published. */
  mlDsaPub?: Uint8Array | null;
  /** RRF_ROOT_MLDSA_SINCE as published; entries logged at or after it must be hybrid. */
  hybridSince?: string | null;
}

export type RootVerifyResult =
  | { ok: true; profile: DetachedProfile; label: string }
  | { ok: false; error: string };

/**
 * Reference verifier for a root log signature, for tests and for anyone
 * porting the policy:
 *   - pqc-hybrid-v1: both halves must verify against the published root keys.
 *   - Ed25519-only on an entry logged before hybridSince (or with no ML-DSA
 *     root key published): accepted as legacy, labelled classical-only.
 *   - Ed25519-only on an entry logged at or after hybridSince: rejected
 *     (downgrade). With an ML-DSA root key published but no hybridSince,
 *     every Ed25519-only signature is rejected, because old and new entries
 *     cannot be told apart.
 */
export async function verifyRrfLogSignature(
  entry: Record<string, unknown>,
  signature: { kid?: unknown; alg?: unknown; sig?: unknown },
  keys: RootVerifyKeys,
): Promise<RootVerifyResult> {
  if (signature.kid !== RRF_ROOT_KID || typeof signature.sig !== "string" || typeof signature.alg !== "string") {
    return { ok: false, error: "rrf_log_signature malformed" };
  }
  const msg = canonicalJson(entry);
  let spki: Uint8Array;
  try { spki = pemToDer(keys.ed25519Pem); } catch { return { ok: false, error: "root Ed25519 key malformed" }; }

  // Decide whether this entry is allowed to be legacy.
  let mlForPolicy: Uint8Array | null | undefined = keys.mlDsaPub;
  if (signature.alg === "Ed25519" && keys.mlDsaPub) {
    const loggedAt = typeof entry.logged_at === "string" ? Date.parse(entry.logged_at) : NaN;
    const since = keys.hybridSince ? Date.parse(keys.hybridSince) : NaN;
    if (!Number.isNaN(loggedAt) && !Number.isNaN(since) && loggedAt < since) {
      mlForPolicy = null; // logged before the cutover: legacy allowed
    }
  }
  const r = await verifyDetached({
    alg: signature.alg,
    value: signature.sig,
    msg,
    ed25519: { spki },
    mlDsaPub: mlForPolicy,
  });
  if (!r.ok) return { ok: false, error: r.error };
  return {
    ok: true,
    profile: r.profile,
    label: profileLabel(r.profile),
  };
}
