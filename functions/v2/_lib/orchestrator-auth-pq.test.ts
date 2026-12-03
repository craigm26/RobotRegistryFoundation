// pqc-hybrid-v1 proof of possession for orchestrators, and registration of the
// ML-DSA-65 half.
import { describe, it, expect } from "vitest";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { onRequest as tokenRoute } from "../orchestrators/[id]/token.js";
import { onRequest as registerRoute } from "../orchestrators/register.js";
import { verifyOrchestratorProof } from "./orchestrator-auth.js";
import { encodeHybridDetached, pqKidOf } from "./pqc-hybrid.js";
import {
  makeEnv, makeEdKeypair, proofHeaders, orchestratorRecord, b64url, type EdKeypair,
} from "../orchestrators/_orch-test-helpers.js";

const ID = "orch-pqpqpqpqpqpq01";
const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));

async function hybridHeaders(id: string, kp: EdKeypair, mlSecret: Uint8Array): Promise<Record<string, string>> {
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(24)));
  const timestamp = new Date().toISOString();
  const msg = new TextEncoder().encode(`${id}:${nonce}:${timestamp}`);
  const ed = new Uint8Array(await crypto.subtle.sign("Ed25519", kp.privateKey, msg));
  return {
    Authorization: `Signature ${encodeHybridDetached(ed, ml_dsa65.sign(msg, mlSecret))}`,
    "X-RRF-Nonce": nonce,
    "X-RRF-Timestamp": timestamp,
  };
}

const reqWith = (headers: Record<string, string>) =>
  new Request(`https://x/v2/orchestrators/${ID}/token`, { headers });

describe("orchestrator proof of possession: pqc-hybrid-v1", () => {
  it("accepts a hybrid proof from an orchestrator that registered an ML-DSA key", async () => {
    const kp = await makeEdKeypair();
    const ml = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
    const env = makeEnv({ [`orchestrator:${ID}`]: orchestratorRecord(ID, kp.pem, { orchestrator_pq_key: b64(ml.publicKey) }) });
    const r = await verifyOrchestratorProof(reqWith(await hybridHeaders(ID, kp, ml.secretKey)), env, ID);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.profile).toBe("pqc-hybrid-v1");
  });

  it("DOWNGRADE: rejects an Ed25519-only proof when the record has an ML-DSA key (uniform 401)", async () => {
    const kp = await makeEdKeypair();
    const ml = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
    const env = makeEnv({ [`orchestrator:${ID}`]: orchestratorRecord(ID, kp.pem, { orchestrator_pq_key: b64(ml.publicKey) }) });
    const r = await verifyOrchestratorProof(reqWith(await proofHeaders(ID, kp)), env, ID);
    expect(r).toEqual({ ok: false, status: 401, error: "Orchestrator proof rejected" });
  });

  it("accepts a legacy Ed25519 proof when the record has no ML-DSA key, labelled ed25519", async () => {
    const kp = await makeEdKeypair();
    const env = makeEnv({ [`orchestrator:${ID}`]: orchestratorRecord(ID, kp.pem) });
    const r = await verifyOrchestratorProof(reqWith(await proofHeaders(ID, kp)), env, ID);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.profile).toBe("ed25519");
  });

  it("rejects a hybrid proof when the record has no ML-DSA key", async () => {
    const kp = await makeEdKeypair();
    const ml = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
    const env = makeEnv({ [`orchestrator:${ID}`]: orchestratorRecord(ID, kp.pem) });
    const r = await verifyOrchestratorProof(reqWith(await hybridHeaders(ID, kp, ml.secretKey)), env, ID);
    expect(r.ok).toBe(false);
  });

  it("rejects a hybrid proof whose ML-DSA half is from another key", async () => {
    const kp = await makeEdKeypair();
    const ml = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
    const other = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
    const env = makeEnv({ [`orchestrator:${ID}`]: orchestratorRecord(ID, kp.pem, { orchestrator_pq_key: b64(ml.publicKey) }) });
    const r = await verifyOrchestratorProof(reqWith(await hybridHeaders(ID, kp, other.secretKey)), env, ID);
    expect(r.ok).toBe(false);
  });

  it("the token route mints for a hybrid proof", async () => {
    const kp = await makeEdKeypair();
    const signKp = await makeEdKeypair();
    const ml = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
    const env = makeEnv(
      { [`orchestrator:${ID}`]: orchestratorRecord(ID, kp.pem, { orchestrator_pq_key: b64(ml.publicKey) }) },
      { RRF_SIGNING_KEY: signKp.pkcs8B64 },
    );
    const res = await tokenRoute({ request: reqWith(await hybridHeaders(ID, kp, ml.secretKey)), env, params: { id: ID } } as any);
    expect(res.status).toBe(200);
  });
});

describe("POST /v2/orchestrators/register: orchestrator_pq_key", () => {
  const ADMIN = "admin-token-under-test";
  const post = (body: unknown) => new Request("https://x/v2/orchestrators/register", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${ADMIN}` },
    body: JSON.stringify(body),
  });

  it("stores the ML-DSA key and pq_kid and reports profile pqc-hybrid-v1", async () => {
    const kp = await makeEdKeypair();
    const ml = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
    const env = makeEnv({}, { RRF_ADMIN_TOKEN: ADMIN });
    const res = await registerRoute({ request: post({
      rrn: "RRN-000000000001", orchestrator_key: kp.pem, orchestrator_pq_key: b64(ml.publicKey),
      fleet_rrns: ["RRN-000000000002"], justification: "j",
    }), env } as any);
    expect(res.status).toBe(201);
    const body = await res.json() as Record<string, string>;
    expect(body.signature_profile).toBe("pqc-hybrid-v1");
    expect(body.orchestrator_pq_kid).toBe(await pqKidOf(ml.publicKey));
    const rec = JSON.parse((env as any).__store[`orchestrator:${body.orchestrator_id}`]);
    expect(rec.orchestrator_pq_key).toBe(b64(ml.publicKey));
  });

  it("400s an orchestrator_pq_key that is not 1952 bytes", async () => {
    const kp = await makeEdKeypair();
    const env = makeEnv({}, { RRF_ADMIN_TOKEN: ADMIN });
    const res = await registerRoute({ request: post({
      rrn: "RRN-000000000001", orchestrator_key: kp.pem, orchestrator_pq_key: b64(new Uint8Array(32)),
      fleet_rrns: ["RRN-000000000002"], justification: "j",
    }), env } as any);
    expect(res.status).toBe(400);
  });

  it("without orchestrator_pq_key reports profile ed25519", async () => {
    const kp = await makeEdKeypair();
    const env = makeEnv({}, { RRF_ADMIN_TOKEN: ADMIN });
    const res = await registerRoute({ request: post({
      rrn: "RRN-000000000001", orchestrator_key: kp.pem, fleet_rrns: ["RRN-000000000002"], justification: "j",
    }), env } as any);
    expect(((await res.json()) as any).signature_profile).toBe("ed25519");
  });
});
