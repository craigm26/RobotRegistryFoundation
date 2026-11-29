/**
 * Sign a transparency-log entry with the RRF root Ed25519 key.
 *
 * Private key, in order of preference:
 *   env.RRF_ROOT_PRIVKEY  -> base64 PKCS8 DER, a Pages secret
 *                            (wrangler pages secret put RRF_ROOT_PRIVKEY)
 *   rrf:root:privkey (KV) -> legacy location, read only when the secret is
 *                            unset. KV is readable by anything with the
 *                            namespace binding, so the secret is preferred;
 *                            delete the KV copy once the secret is live.
 * Public key: rrf:root:pubkey (KV) -> PEM, served by .well-known/rrf-root-pubkey.pem
 *
 * Used by compliance-bundle POST to bind the public proof to the RRF
 * authority. Signature is over canonicalJson(entry) — the entry shape
 * MUST match what the proof endpoint returns.
 */

import { canonicalJson } from "rcan-ts";

export interface RrfLogSignature {
  kid: "rrf-root";
  alg: "Ed25519";
  sig: string;  // base64 standard
}

export async function signLogEntry(
  env: { RRF_KV: KVNamespace; RRF_ROOT_PRIVKEY?: string },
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
  const sigBuffer = await crypto.subtle.sign("Ed25519", key, canon);
  const sig = btoa(String.fromCharCode(...new Uint8Array(sigBuffer)));

  return { kid: "rrf-root", alg: "Ed25519", sig };
}
