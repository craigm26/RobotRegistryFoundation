/**
 * Verify a cert-intake POST body's rig + witness signatures.
 *
 * Flow:
 *   1. Validate sig blobs (kid + sig strings present).
 *   2. Validate ran_at is finite number; convert to ISO string for window-check.
 *   3. Resolve rig_signature.kid via cert-rig-resolve.
 *   4. Resolve witness_signature.kid via cert-witness-resolve.
 *   5. Cross-check witness.rig_id === rig.rig_id (scope check).
 *   6. Reconstruct canonical_json(body - {rig_signature, witness_signature}).
 *   7. Verify the rig sig, then the witness sig, under the pqc-hybrid-v1
 *      detached-slot policy (_lib/pqc-hybrid.ts verifyDetached):
 *        - slot alg "pqc-hybrid-v1", sig "pqc-hybrid-v1.<ed>.<ml>": both
 *          halves must verify; the kid mapping must carry pq_signing_pub.
 *        - slot alg "Ed25519" (or absent), legacy base64 sig: accepted as
 *          classical-only when the mapping has no pq_signing_pub, REJECTED
 *          (downgrade) when it has one.
 *   8. Return {ok, rig, witness, profiles} or structured error.
 *
 * Signing input is unchanged: canonical_json(body - {rig_signature,
 * witness_signature}).
 */

import { canonicalJson } from "rcan-ts";
import type { RigKidMapping, WitnessKidMapping } from "./types.js";
import { resolveRigKid } from "./cert-rig-resolve.js";
import { resolveWitnessKid } from "./cert-witness-resolve.js";
import { b64AnyToBytes, verifyDetached, type DetachedProfile } from "./pqc-hybrid.js";

export type VerifyHilOk = {
  ok: true;
  rig: RigKidMapping;
  witness: WitnessKidMapping;
  /** Per-signature profile: "pqc-hybrid-v1", or "ed25519" (classical signature only). */
  profiles: { rig: DetachedProfile; witness: DetachedProfile };
};
export type VerifyHilErr = { ok: false; status: number; error: string };
export type VerifyHilResult = VerifyHilOk | VerifyHilErr;

function pqPubOf(m: { pq_signing_pub?: string }): Uint8Array | null {
  if (!m.pq_signing_pub) return null;
  return b64AnyToBytes(m.pq_signing_pub);
}

export async function verifyHilEvidence(
  env: { RRF_KV: KVNamespace },
  payload: Record<string, unknown>,
): Promise<VerifyHilResult> {
  const rigSig = payload["rig_signature"];
  const witnessSig = payload["witness_signature"];
  if (!rigSig || typeof rigSig !== "object" || !witnessSig || typeof witnessSig !== "object") {
    return { ok: false, status: 400, error: "rig_signature and witness_signature both required" };
  }
  const rigKid = (rigSig as { kid?: unknown }).kid;
  const rigSigB64 = (rigSig as { sig?: unknown }).sig;
  const witnessKid = (witnessSig as { kid?: unknown }).kid;
  const witnessSigB64 = (witnessSig as { sig?: unknown }).sig;
  if (typeof rigKid !== "string" || typeof rigSigB64 !== "string" ||
      typeof witnessKid !== "string" || typeof witnessSigB64 !== "string") {
    return { ok: false, status: 400, error: "rig_signature and witness_signature must each have string kid + sig" };
  }

  const ranAt = payload["ran_at"];
  if (typeof ranAt !== "number" || !Number.isFinite(ranAt)) {
    return { ok: false, status: 400, error: "ran_at missing or not a finite number" };
  }
  const ranDate = new Date(ranAt * 1000);
  if (Number.isNaN(ranDate.getTime())) {
    return { ok: false, status: 400, error: "ran_at out of valid timestamp range" };
  }
  const ranAtIso = ranDate.toISOString();

  const rig = await resolveRigKid(env, rigKid, ranAtIso);
  if (!rig) {
    return { ok: false, status: 403, error: `rig kid ${rigKid} not registered or outside validity window for ran_at ${ranAtIso}` };
  }
  const witness = await resolveWitnessKid(env, witnessKid, ranAtIso);
  if (!witness) {
    return { ok: false, status: 403, error: `witness kid ${witnessKid} not registered or outside validity window for ran_at ${ranAtIso}` };
  }
  if (witness.rig_id !== rig.rig_id) {
    return { ok: false, status: 403, error: `witness ${witnessKid} is paired with rig ${witness.rig_id}, not ${rig.rig_id} (scope mismatch)` };
  }

  const core: Record<string, unknown> = { ...payload };
  delete core["rig_signature"];
  delete core["witness_signature"];
  const msg = canonicalJson(core);

  const check = async (
    who: "rig" | "witness",
    kid: string,
    slot: unknown,
    value: string,
    mapping: { signing_pub: string; pq_signing_pub?: string },
  ): Promise<VerifyHilErr | DetachedProfile> => {
    const alg = (slot as { alg?: unknown }).alg;
    let ed: Uint8Array;
    let ml: Uint8Array | null;
    try {
      ed = b64AnyToBytes(mapping.signing_pub);
      ml = pqPubOf(mapping);
    } catch {
      return { ok: false, status: 500, error: `registered key for ${who} kid ${kid} is malformed` };
    }
    const r = await verifyDetached({
      alg: typeof alg === "string" ? alg : undefined,
      value,
      msg,
      ed25519: { raw: ed },
      mlDsaPub: ml,
    });
    if (r.ok) return r.profile;
    if (r.reason === "malformed" || r.reason === "alg_mismatch") {
      return { ok: false, status: 400, error: `malformed ${who} signature for kid ${kid}: ${r.error}` };
    }
    return { ok: false, status: 401, error: `${who} signature did not verify against registered pub for kid ${kid}: ${r.error}` };
  };

  const rigP = await check("rig", rigKid, rigSig, rigSigB64, rig);
  if (typeof rigP !== "string") return rigP;
  const witnessP = await check("witness", witnessKid, witnessSig, witnessSigB64, witness);
  if (typeof witnessP !== "string") return witnessP;

  return { ok: true, rig, witness, profiles: { rig: rigP, witness: witnessP } };
}
