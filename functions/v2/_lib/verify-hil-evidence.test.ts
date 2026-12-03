import { describe, it, expect, vi } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { canonicalJson } from "rcan-ts";
import { verifyHilEvidence } from "./verify-hil-evidence.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { encodeHybridDetached } from "./pqc-hybrid.js";

function b64(u8: Uint8Array): string {
  return Buffer.from(u8).toString("base64");
}

function makeEnv(initial: Record<string, string> = {}) {
  const store: Record<string, string> = { ...initial };
  return {
    RRF_KV: {
      get: vi.fn(async (k: string) => store[k] ?? null),
      put: vi.fn(),
      list: vi.fn(async ({ prefix }: { prefix: string }) => ({
        keys: Object.keys(store).filter(k => k.startsWith(prefix)).map(name => ({ name })),
        list_complete: true,
      })),
      delete: vi.fn(),
    } as unknown as KVNamespace,
  };
}

function makeBody(overrides: Record<string, unknown> = {}) {
  return {
    schema_version: "1.0",
    property_id: "SF-001",
    rig: "bob",
    robot_class: "so-arm101",
    ran_at: 1777939200.0, // 2026-05-05T00:00:00Z — after valid_from 2026-05-04
    iterations: 10,
    results: [{ iteration: 1, latency_ms: 47, pass: true }],
    all_pass: true,
    ...overrides,
  };
}

function signAndAttach(body: Record<string, unknown>, rigPriv: Uint8Array, witnessPriv: Uint8Array, rigKid: string, witnessKid: string) {
  const core = { ...body };
  delete (core as { rig_signature?: unknown }).rig_signature;
  delete (core as { witness_signature?: unknown }).witness_signature;
  const msg = canonicalJson(core);
  const rigSig = ed25519.sign(msg, rigPriv);
  const witnessSig = ed25519.sign(msg, witnessPriv);
  return {
    ...body,
    rig_signature: { kid: rigKid, alg: "Ed25519", sig: b64(rigSig) },
    witness_signature: { kid: witnessKid, alg: "Ed25519", sig: b64(witnessSig) },
  };
}

describe("verifyHilEvidence", () => {
  it("returns ok with rig + witness records on a fresh, well-formed body", async () => {
    const rigPriv = crypto.getRandomValues(new Uint8Array(32));
    const rigPub = ed25519.getPublicKey(rigPriv);
    const witnessPriv = crypto.getRandomValues(new Uint8Array(32));
    const witnessPub = ed25519.getPublicKey(witnessPriv);
    const env = makeEnv({
      "cert-rig:bob-rig-2026:2026-05-04T00:00:00Z": JSON.stringify({
        rig_id: "bob",
        rrn: "RRN-000000000002",
        signing_pub: b64(rigPub),
        valid_from: "2026-05-04T00:00:00Z",
        registered_at: "2026-05-04T00:00:00Z",
      }),
      "cert-witness:witness-bob-craigm:2026-05-04T00:00:00Z": JSON.stringify({
        witness_id: "craigm",
        rig_id: "bob",
        signing_pub: b64(witnessPub),
        valid_from: "2026-05-04T00:00:00Z",
        registered_at: "2026-05-04T00:00:00Z",
      }),
    });
    const body = signAndAttach(makeBody(), rigPriv, witnessPriv, "bob-rig-2026", "witness-bob-craigm");
    const result = await verifyHilEvidence(env, body);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.rig.rrn).toBe("RRN-000000000002");
      expect(result.witness.rig_id).toBe("bob");
    }
  });

  it("returns ok=false 403 when rig kid is not registered", async () => {
    const env = makeEnv({});
    const body = makeBody({
      rig_signature: { kid: "ghost", alg: "Ed25519", sig: "AA==" },
      witness_signature: { kid: "ghost-witness", alg: "Ed25519", sig: "AA==" },
    });
    const result = await verifyHilEvidence(env, body);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.status).toBe(403);
      expect(result.error).toMatch(/rig.*kid.*not.*registered/i);
    }
  });

  it("returns ok=false 401 when rig sig does not verify", async () => {
    const rigPriv = crypto.getRandomValues(new Uint8Array(32));
    const witnessPriv = crypto.getRandomValues(new Uint8Array(32));
    const witnessPub = ed25519.getPublicKey(witnessPriv);
    // Register rig with a *different* pub than the one signing.
    const otherPub = ed25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)));
    const env = makeEnv({
      "cert-rig:bob-rig-2026:2026-05-04T00:00:00Z": JSON.stringify({
        rig_id: "bob",
        rrn: "RRN-000000000002",
        signing_pub: b64(otherPub),
        valid_from: "2026-05-04T00:00:00Z",
        registered_at: "2026-05-04T00:00:00Z",
      }),
      "cert-witness:witness-bob-craigm:2026-05-04T00:00:00Z": JSON.stringify({
        witness_id: "craigm",
        rig_id: "bob",
        signing_pub: b64(witnessPub),
        valid_from: "2026-05-04T00:00:00Z",
        registered_at: "2026-05-04T00:00:00Z",
      }),
    });
    const body = signAndAttach(makeBody(), rigPriv, witnessPriv, "bob-rig-2026", "witness-bob-craigm");
    const result = await verifyHilEvidence(env, body);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.status).toBe(401);
      expect(result.error).toMatch(/rig.*signature/i);
    }
  });

  it("returns ok=false 403 when witness.rig_id does not match rig.rig_id (scope mismatch)", async () => {
    const rigPriv = crypto.getRandomValues(new Uint8Array(32));
    const rigPub = ed25519.getPublicKey(rigPriv);
    const witnessPriv = crypto.getRandomValues(new Uint8Array(32));
    const witnessPub = ed25519.getPublicKey(witnessPriv);
    const env = makeEnv({
      "cert-rig:bob-rig-2026:2026-05-04T00:00:00Z": JSON.stringify({
        rig_id: "bob",
        rrn: "RRN-000000000002",
        signing_pub: b64(rigPub),
        valid_from: "2026-05-04T00:00:00Z",
        registered_at: "2026-05-04T00:00:00Z",
      }),
      "cert-witness:witness-foo-bar:2026-05-04T00:00:00Z": JSON.stringify({
        witness_id: "bar",
        rig_id: "foo",  // pairs with a *different* rig
        signing_pub: b64(witnessPub),
        valid_from: "2026-05-04T00:00:00Z",
        registered_at: "2026-05-04T00:00:00Z",
      }),
    });
    const body = signAndAttach(makeBody(), rigPriv, witnessPriv, "bob-rig-2026", "witness-foo-bar");
    const result = await verifyHilEvidence(env, body);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.status).toBe(403);
      expect(result.error).toMatch(/scope|rig_id|pairing/i);
    }
  });
});

// ---------------------------------------------------------------- pqc-hybrid-v1


describe("verifyHilEvidence: pqc-hybrid-v1", () => {
  function signer() {
    const edPriv = crypto.getRandomValues(new Uint8Array(32));
    const ml = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
    return { edPriv, edPub: ed25519.getPublicKey(edPriv), ml };
  }
  function envFor(rig: ReturnType<typeof signer>, witness: ReturnType<typeof signer>, rigPq: boolean, witnessPq: boolean) {
    return makeEnv({
      "cert-rig:bob-rig-2026:2026-05-04T00:00:00Z": JSON.stringify({
        rig_id: "bob", rrn: "RRN-000000000002", signing_pub: b64(rig.edPub),
        ...(rigPq ? { pq_signing_pub: b64(rig.ml.publicKey) } : {}),
        valid_from: "2026-05-04T00:00:00Z", registered_at: "2026-05-04T00:00:00Z",
      }),
      "cert-witness:witness-bob-craigm:2026-05-04T00:00:00Z": JSON.stringify({
        witness_id: "craigm", rig_id: "bob", signing_pub: b64(witness.edPub),
        ...(witnessPq ? { pq_signing_pub: b64(witness.ml.publicKey) } : {}),
        valid_from: "2026-05-04T00:00:00Z", registered_at: "2026-05-04T00:00:00Z",
      }),
    });
  }
  function slot(kid: string, s: ReturnType<typeof signer>, msg: Uint8Array, hybrid: boolean) {
    return hybrid
      ? { kid, alg: "pqc-hybrid-v1", sig: encodeHybridDetached(ed25519.sign(msg, s.edPriv), ml_dsa65.sign(msg, s.ml.secretKey)) }
      : { kid, alg: "Ed25519", sig: b64(ed25519.sign(msg, s.edPriv)) };
  }
  function signed(rig: ReturnType<typeof signer>, witness: ReturnType<typeof signer>, rigHybrid: boolean, witnessHybrid: boolean) {
    const body = makeBody();
    const msg = canonicalJson(body);
    return {
      ...body,
      rig_signature: slot("bob-rig-2026", rig, msg, rigHybrid),
      witness_signature: slot("witness-bob-craigm", witness, msg, witnessHybrid),
    };
  }

  it("accepts hybrid rig + witness signatures and reports both profiles", async () => {
    const rig = signer(); const witness = signer();
    const r = await verifyHilEvidence(envFor(rig, witness, true, true), signed(rig, witness, true, true));
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.profiles).toEqual({ rig: "pqc-hybrid-v1", witness: "pqc-hybrid-v1" });
  });

  it("accepts legacy Ed25519 from kids with no ML-DSA key, labelled ed25519", async () => {
    const rig = signer(); const witness = signer();
    const r = await verifyHilEvidence(envFor(rig, witness, false, false), signed(rig, witness, false, false));
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.profiles).toEqual({ rig: "ed25519", witness: "ed25519" });
  });

  it("accepts a mixed pair (hybrid rig, legacy witness) when only the rig registered ML-DSA", async () => {
    const rig = signer(); const witness = signer();
    const r = await verifyHilEvidence(envFor(rig, witness, true, false), signed(rig, witness, true, false));
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.profiles).toEqual({ rig: "pqc-hybrid-v1", witness: "ed25519" });
  });

  it("DOWNGRADE: rejects an Ed25519-only rig signature when the rig kid has an ML-DSA key", async () => {
    const rig = signer(); const witness = signer();
    const r = await verifyHilEvidence(envFor(rig, witness, true, true), signed(rig, witness, false, true));
    expect(r.ok).toBe(false);
    if (!r.ok) { expect(r.status).toBe(401); expect(r.error).toMatch(/rig signature.*ML-DSA/); }
  });

  it("DOWNGRADE: rejects an Ed25519-only witness signature when the witness kid has an ML-DSA key", async () => {
    const rig = signer(); const witness = signer();
    const r = await verifyHilEvidence(envFor(rig, witness, true, true), signed(rig, witness, true, false));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(/witness signature/);
  });

  it("rejects a hybrid signature from a kid with no ML-DSA key on record", async () => {
    const rig = signer(); const witness = signer();
    const r = await verifyHilEvidence(envFor(rig, witness, false, false), signed(rig, witness, true, false));
    expect(r.ok).toBe(false);
  });

  it("rejects a hybrid signature whose ML-DSA half is from another key", async () => {
    const rig = signer(); const witness = signer(); const other = signer();
    const body = makeBody();
    const msg = canonicalJson(body);
    const payload = {
      ...body,
      rig_signature: { kid: "bob-rig-2026", alg: "pqc-hybrid-v1", sig: encodeHybridDetached(ed25519.sign(msg, rig.edPriv), ml_dsa65.sign(msg, other.ml.secretKey)) },
      witness_signature: slot("witness-bob-craigm", witness, msg, true),
    };
    const r = await verifyHilEvidence(envFor(rig, witness, true, true), payload);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.status).toBe(401);
  });
});
