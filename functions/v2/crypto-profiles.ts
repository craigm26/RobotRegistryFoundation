/**
 * GET /v2/crypto-profiles  (R3)
 * Plan 6 Task 5 — RCAN crypto-profile registry.
 *
 * Surfaces the named crypto profiles the protocol supports. Sourced from
 * rcan-spec §8 (crypto-profile decision).
 */

const CRYPTO_PROFILES = [
  {
    name: "pqc-hybrid-v1",
    alg: "ML-DSA-65 + Ed25519 (hybrid)",
    status: "current",
    since_version: "3.0.0",
    description:
      "ML-DSA-65 (FIPS 204, pure mode, empty context) and Ed25519 (RFC 8032) over the same bytes; both must verify. " +
      "Detached slots carry alg \"pqc-hybrid-v1\", the value pqc-hybrid-v1.<ed25519 base64url>.<ml-dsa-65 base64url>, and pq_kid.",
  },
  {
    name: "ed25519",
    alg: "Ed25519",
    status: "legacy",
    since_version: "3.0.0",
    description:
      "Classical signature only. Still verified for records signed before their signer had an ML-DSA-65 key; " +
      "rejected from any signer whose key on record has an ML-DSA-65 half.",
  },
];

/**
 * What the registry itself signs with. Kept here so the profile list and the
 * registry's own behaviour are described in one place.
 */
const REGISTRY_SIGNING = {
  root_log_key: {
    kid: "rrf-root",
    profile: "pqc-hybrid-v1 when RRF_ROOT_MLDSA_SEED is configured; ed25519 otherwise, and each such signature says so in a note",
    ed25519_pubkey: "/.well-known/rrf-root-pubkey.pem",
    ml_dsa_pubkey: "/.well-known/rrf-root-mldsa-pubkey.json",
    keys: "/v2/keys/rrf-root",
    legacy_entries: "entries logged before hybrid_since keep their Ed25519-only signatures and verify as classical signature only",
  },
  m2m_trusted_jwt: {
    profile: "ed25519",
    reason: "JOSE has no registered hybrid ML-DSA + EdDSA algorithm yet; tokens live 24 h and no stored record depends on them",
  },
};

export const onRequest: PagesFunction = async ({ request }) => {
  if (request.method !== "GET") {
    return new Response(JSON.stringify({ error: "Method not allowed" }), {
      status: 405, headers: { "Content-Type": "application/json" },
    });
  }
  const body = {
    matrix_version: "1.0",
    profiles: CRYPTO_PROFILES,
    registry_signing: REGISTRY_SIGNING,
  };
  return new Response(JSON.stringify(body), {
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "public, max-age=300",
    },
  });
};
