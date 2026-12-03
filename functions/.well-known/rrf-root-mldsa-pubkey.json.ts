/**
 * GET /.well-known/rrf-root-mldsa-pubkey.json
 *
 * The ML-DSA-65 (FIPS 204) half of the RRF root signing identity
 * (pqc-hybrid-v1). The Ed25519 half stays at /.well-known/rrf-root-pubkey.pem.
 * Root log signatures with alg "pqc-hybrid-v1" carry pq_kid; both halves
 * must verify.
 *
 * The public key is derived from the RRF_ROOT_MLDSA_SEED secret, so it is
 * published exactly when the registry can sign with it. While the secret is
 * absent this answers 404 with a note, and root log entries are signed
 * Ed25519 only.
 *
 * hybrid_since (RRF_ROOT_MLDSA_SINCE): root log entries with logged_at at or
 * after this time must carry a pqc-hybrid-v1 signature; an Ed25519-only root
 * signature on such an entry is a downgrade and verifiers reject it. Entries
 * logged earlier keep their Ed25519-only signatures (classical signature only).
 */

import { bytesToB64 } from "../v2/_lib/pqc-hybrid.js";
import { RRF_ROOT_KID, getRootHybridSince, getRootMlDsa } from "../v2/_lib/rrf-root-key.js";

export interface Env {
  RRF_ROOT_MLDSA_SEED?: string;
  RRF_ROOT_MLDSA_SINCE?: string;
}

export const onRequest: PagesFunction<Env> = async ({ request, env }) => {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return Response.json({ error: "Method not allowed" }, { status: 405 });
  }
  let ml;
  try {
    ml = await getRootMlDsa(env);
  } catch {
    return Response.json({ error: "RRF root ML-DSA key misconfigured" }, {
      status: 500, headers: { "Cache-Control": "no-store" },
    });
  }
  if (!ml) {
    return Response.json({
      error: "RRF root ML-DSA-65 key not provisioned",
      note: "root log entries are currently signed with Ed25519 only (classical signature only)",
      ed25519_pubkey_url: "/.well-known/rrf-root-pubkey.pem",
    }, { status: 404, headers: { "Cache-Control": "no-cache" } });
  }
  return Response.json({
    kid: RRF_ROOT_KID,
    profile: "pqc-hybrid-v1",
    alg: "ML-DSA-65",
    public_key_b64: bytesToB64(ml.publicKey),
    pq_kid: ml.pqKid,
    hybrid_since: getRootHybridSince(env),
    ed25519_pubkey_url: "/.well-known/rrf-root-pubkey.pem",
    signature_format: "pqc-hybrid-v1.<ed25519 base64url>.<ml-dsa-65 base64url>, both over canonicalJson(entry)",
  }, { headers: { "Cache-Control": "public, max-age=3600" } });
};
