/**
 * /v2/robots/:rrn/sbom
 * RCAN v2.1 §12 — SBOM registry + RRF countersigning.
 *
 * POST — robot submits a CycloneDX SBOM signed with its registered ML-DSA-65
 *        key; RRF verifies the signature, then countersigns it
 *
 * Countersignature (x-rcan.rrf_countersig, signing input unchanged):
 *   RRF_SIGNING_KEY + RRF_ROOT_MLDSA_SEED -> pqc-hybrid-v1 combined value
 *       pqc-hybrid-v1.<ed25519 b64url>.<ml-dsa-65 b64url>, with
 *       rrf_countersig_alg "pqc-hybrid-v1" and rrf_countersig_pq_kid
 *       (root ML-DSA key, /.well-known/rrf-root-mldsa-pubkey.json).
 *   RRF_SIGNING_KEY only -> Ed25519 b64url as before, rrf_countersig_alg
 *       "Ed25519" and a note saying it is a classical signature only.
 *   neither -> development placeholder (SHA-256 hex, not a signature),
 *       rrf_countersig_alg "none-dev-placeholder".
 * GET  — retrieve the latest countersigned SBOM for a robot
 *
 * KV binding: RRF_KV
 * Key pattern: sbom:{rrn}
 */

import { verifyComplianceSubmission } from "../../_lib/compliance-auth.js";
import { API_BASE } from "../../_lib/api-base.js";
import { encodeHybridDetached, mlDsaSign } from "../../_lib/pqc-hybrid.js";
import { getRootMlDsa } from "../../_lib/rrf-root-key.js";

export interface Env {
  RRF_KV: KVNamespace;
  RRF_SIGNING_KEY?: string;  // Ed25519 private key (base64), optional for mock
  RRF_ROOT_MLDSA_SEED?: string;  // ML-DSA-65 seed; adds the PQ half to the countersig
}

export const onRequest: PagesFunction<Env> = async (context) => {
  const { request, env, params } = context;
  const rrn = params["rrn"] as string;

  if (!rrn || !rrn.match(/^RRN-[0-9]{12}$/)) {
    return new Response(JSON.stringify({ error: "Invalid RRN format" }), {
      status: 400, headers: { "Content-Type": "application/json" },
    });
  }

  if (request.method === "GET") return handleGet(env, rrn);
  if (request.method === "POST") return handlePost(request, env, rrn);

  return new Response(JSON.stringify({ error: "Method not allowed" }), {
    status: 405, headers: { "Content-Type": "application/json" },
  });
};

async function handleGet(env: Env, rrn: string): Promise<Response> {
  const key = `sbom:${rrn}`;
  const stored = await env.RRF_KV.get(key, "text");
  if (!stored) {
    return new Response(JSON.stringify({ error: "SBOM not found", rrn }), {
      status: 404, headers: { "Content-Type": "application/json" },
    });
  }
  return new Response(stored, {
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "public, max-age=300",
    },
  });
}

async function handlePost(request: Request, env: Env, rrn: string): Promise<Response> {
  try {
    return await _handlePost(request, env, rrn);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return new Response(JSON.stringify({ error: "Internal error", detail: msg }), {
      status: 500, headers: { "Content-Type": "application/json" },
    });
  }
}

async function _handlePost(request: Request, env: Env, rrn: string): Promise<Response> {
  // Authenticate: the submission must be signed by the ML-DSA-65 key registered
  // for this RRN. `result.document` is the body stripped of its envelope fields.
  const result = await verifyComplianceSubmission(request, env, `robot:${rrn}`);
  if (!result.ok) {
    return new Response(JSON.stringify({ error: result.error }), {
      status: result.status, headers: { "Content-Type": "application/json" },
    });
  }
  const sbom = result.document;

  // Validate CycloneDX format
  if (sbom.bomFormat !== "CycloneDX") {
    return new Response(JSON.stringify({ error: "bomFormat must be 'CycloneDX'" }), {
      status: 400, headers: { "Content-Type": "application/json" },
    });
  }

  // Validate RCAN extension
  const rcanExt = sbom["x-rcan"] as Record<string, unknown> | undefined;
  if (!rcanExt || rcanExt.rrn !== rrn) {
    return new Response(
      JSON.stringify({ error: "x-rcan.rrn must match URL rrn" }),
      { status: 400, headers: { "Content-Type": "application/json" } },
    );
  }

  // RRF countersignature — sign canonical SBOM JSON
  const canonicalJson = JSON.stringify({ ...sbom, rrf_countersig: undefined });
  const cs = await signWithRRFKey(canonicalJson, env.RRF_SIGNING_KEY, env.RRF_ROOT_MLDSA_SEED);
  const countersig = cs.sig;

  // Add RRF countersig to the x-rcan extension
  const countersignedSbom = {
    ...sbom,
    "x-rcan": {
      ...rcanExt,
      rrf_countersig:  countersig,
      rrf_countersig_alg: cs.alg,
      ...(cs.pq_kid ? { rrf_countersig_pq_kid: cs.pq_kid } : {}),
      ...(cs.note ? { rrf_countersig_note: cs.note } : {}),
      rrf_countersigned_at: new Date().toISOString(),
    },
    rrf_submitted_at: new Date().toISOString(),
  };

  const stored = JSON.stringify(countersignedSbom);
  await env.RRF_KV.put(`sbom:${rrn}`, stored, { expirationTtl: 365 * 24 * 3600 });
  // History
  await env.RRF_KV.put(`sbom:history:${rrn}:${Date.now()}`, stored, {
    expirationTtl: 365 * 24 * 3600 * 3,
  });

  return new Response(
    JSON.stringify({
      ok:              true,
      rrn,
      rrf_countersig:  countersig,
      rrf_countersig_alg: cs.alg,
      ...(cs.pq_kid ? { rrf_countersig_pq_kid: cs.pq_kid } : {}),
      ...(cs.note ? { rrf_countersig_note: cs.note } : {}),
      sbom_url:        `${API_BASE}/v2/robots/${rrn}/sbom`,
      countersigned_at: new Date().toISOString(),
    }),
    { status: 201, headers: { "Content-Type": "application/json" } },
  );
}

interface Countersig {
  sig: string;
  alg: "pqc-hybrid-v1" | "Ed25519" | "none-dev-placeholder";
  pq_kid?: string;
  note?: string;
}

export async function signWithRRFKey(data: string, signingKey?: string, mlDsaSeed?: string): Promise<Countersig> {
  // If RRF_SIGNING_KEY is unset, return a deterministic placeholder for
  // development. It is labelled as such and is not a signature.
  if (!signingKey) {
    const encoder = new TextEncoder();
    const hashBuffer = await crypto.subtle.digest("SHA-256", encoder.encode(data));
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return {
      sig: hashArray.map((b) => b.toString(16).padStart(2, "0")).join(""),
      alg: "none-dev-placeholder",
      note: "RRF_SIGNING_KEY not configured; SHA-256 placeholder, not a signature",
    };
  }

  // Ed25519 via Web Crypto. Key is stored as base64-encoded PKCS8 DER.
  const keyBytes = Uint8Array.from(atob(signingKey.trim()), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey(
    "pkcs8", keyBytes,
    { name: "Ed25519" },
    false, ["sign"],
  );
  const msg = new TextEncoder().encode(data);
  const edSig = new Uint8Array(await crypto.subtle.sign("Ed25519", key, msg));

  const ml = await getRootMlDsa({ RRF_ROOT_MLDSA_SEED: mlDsaSeed });
  if (!ml) {
    const sig = btoa(String.fromCharCode(...edSig))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
    return { sig, alg: "Ed25519", note: "classical signature only (Ed25519): RRF_ROOT_MLDSA_SEED is not configured" };
  }
  return {
    sig: encodeHybridDetached(edSig, mlDsaSign(ml.secretKey, msg)),
    alg: "pqc-hybrid-v1",
    pq_kid: ml.pqKid,
  };
}
