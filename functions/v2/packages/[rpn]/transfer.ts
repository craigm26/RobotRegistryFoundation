/**
 * POST /v2/packages/[rpn]/transfer — co-signed owner key rotation.
 *
 * Requires co-signature by BOTH the current publisher key (`by_old_key`) and
 * the incoming publisher key (`by_new_key`), proving consent from the old owner
 * and possession of the new keypair. Both envelopes must bind `rpn`,
 * `action: "transfer"`, `new_pq_signing_pub`, `new_pq_kid`, and `new_ed25519_pub`.
 */

import { isValidId } from "../../_lib/id.js";
import type { PackageRecord } from "../../_lib/types.js";
import { verifyBody } from "rcan-ts";

export interface Env { RRF_KV: KVNamespace }

const CO_SIGNED_FIELDS = [
  "rpn",
  "action",
  "new_pq_signing_pub",
  "new_pq_kid",
  "new_ed25519_pub",
] as const;

function err(message: string, status: number): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function hasSig(obj: Record<string, unknown>): boolean {
  const sig = obj.sig as Record<string, unknown> | undefined;
  return Boolean(sig?.ml_dsa && sig?.ed25519 && sig?.ed25519_pub);
}

export const onRequestPost: PagesFunction<Env, "rpn"> = async ({ request, env, params }) => {
  const rpn = params.rpn as string;
  if (!isValidId(rpn, "RPN")) return err("Malformed RPN", 400);

  const raw = await env.RRF_KV.get(`package:${rpn}`);
  if (!raw) return err(`No package with RPN ${rpn}`, 404);
  const record = JSON.parse(raw) as PackageRecord;

  if (record.status === "revoked") return err("Package is revoked; cannot transfer", 400);

  let body: Record<string, unknown>;
  try { body = (await request.json()) as Record<string, unknown>; }
  catch { return err("Invalid JSON body", 400); }

  const byOld = body.by_old_key as Record<string, unknown> | undefined;
  const byNew = body.by_new_key as Record<string, unknown> | undefined;
  if (!byOld || typeof byOld !== "object" || !byNew || typeof byNew !== "object") {
    return err("Co-signed transfer requires by_old_key and by_new_key envelopes", 400);
  }
  if (!hasSig(byOld) || !hasSig(byNew)) {
    return err("Unsigned transfer envelope not permitted", 400);
  }

  for (const k of CO_SIGNED_FIELDS) {
    if (typeof byOld[k] !== "string" || !byOld[k] || byOld[k] !== byNew[k]) {
      return err(`by_old_key and by_new_key must agree on required field: ${k}`, 400);
    }
  }
  if (byOld.rpn !== rpn || byOld.action !== "transfer") {
    return err("Signed envelopes must bind rpn matching URL and action:'transfer'", 400);
  }

  const oldSig = byOld.sig as Record<string, unknown>;
  const newSig = byNew.sig as Record<string, unknown>;
  if (oldSig.ed25519_pub !== record.publisher.ed25519_pub) {
    return err("by_old_key.sig.ed25519_pub does not match registered publisher key", 400);
  }
  if (newSig.ed25519_pub !== byNew.new_ed25519_pub) {
    return err("by_new_key.sig.ed25519_pub must match new_ed25519_pub", 400);
  }

  // Verify by_old_key against the CURRENT stored publisher key.
  let oldVerified = false;
  try {
    const oldPqPub = Uint8Array.from(atob(record.publisher.pq_signing_pub), c => c.charCodeAt(0));
    oldVerified = await verifyBody(byOld, oldPqPub);
  } catch { /* oldVerified stays false */ }
  if (!oldVerified) return err("Old key signature verification failed", 400);

  // Verify by_new_key against the incoming new_pq_signing_pub (proof of possession).
  let newVerified = false;
  try {
    const newPqPub = Uint8Array.from(atob(byNew.new_pq_signing_pub as string), c => c.charCodeAt(0));
    newVerified = await verifyBody(byNew, newPqPub);
  } catch { /* newVerified stays false */ }
  if (!newVerified) return err("New key signature verification failed", 400);

  // Rotate the publisher block to the new key.
  record.publisher = {
    pq_signing_pub: byNew.new_pq_signing_pub as string,
    pq_kid: byNew.new_pq_kid as string,
    ed25519_pub: byNew.new_ed25519_pub as string,
  };
  await env.RRF_KV.put(`package:${rpn}`, JSON.stringify(record));

  return new Response(JSON.stringify(record), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
};
