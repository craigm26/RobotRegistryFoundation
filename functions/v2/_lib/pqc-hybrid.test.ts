import { describe, it, expect } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { verifyMlDsa } from "rcan-ts";
import {
  PQC_HYBRID_V1, encodeHybridDetached, parseHybridDetached, mlDsaKeysFromSeed, mlDsaSign,
  mlDsaVerify, parseMlDsaSeed, pqKidOf, verifyDetached, bytesToB64,
} from "./pqc-hybrid.js";

function hybridSigner() {
  const edPriv = crypto.getRandomValues(new Uint8Array(32));
  const edPub = ed25519.getPublicKey(edPriv);
  const ml = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
  return {
    edPub, mlPub: ml.publicKey,
    signHybrid: (m: Uint8Array) => encodeHybridDetached(ed25519.sign(m, edPriv), ml_dsa65.sign(m, ml.secretKey)),
    signEd: (m: Uint8Array) => bytesToB64(ed25519.sign(m, edPriv)),
    signMl: (m: Uint8Array) => ml_dsa65.sign(m, ml.secretKey),
    signEdRaw: (m: Uint8Array) => ed25519.sign(m, edPriv),
  };
}

const msg = new TextEncoder().encode('{"hello":"registry"}');

describe("pqc-hybrid-v1 detached value", () => {
  it("round-trips the combined string", () => {
    const s = hybridSigner();
    const v = s.signHybrid(msg);
    expect(v.startsWith(`${PQC_HYBRID_V1}.`)).toBe(true);
    expect(v.split(".")).toHaveLength(3);
    expect(v).not.toMatch(/[+/=]/);
    const p = parseHybridDetached(v)!;
    expect(p.ed25519).toHaveLength(64);
    expect(p.mlDsa).toHaveLength(3309);
  });

  it("rejects malformed combined strings", () => {
    expect(parseHybridDetached("pqc-hybrid-v1.abc")).toBeNull();
    expect(parseHybridDetached("pqc-hybrid-v1.abc.def")).toBeNull();
    expect(parseHybridDetached("Ed25519.abc.def")).toBeNull();
  });

  it("pq_kid is the first 8 hex of sha256(pub)", async () => {
    const pub = new Uint8Array(1952).fill(7);
    const h = new Uint8Array(await crypto.subtle.digest("SHA-256", pub));
    const want = Array.from(h.slice(0, 4), (x) => x.toString(16).padStart(2, "0")).join("");
    expect(await pqKidOf(pub)).toBe(want);
  });

  it("parses the seed as base64 or hex and rejects other lengths", () => {
    const seed = crypto.getRandomValues(new Uint8Array(32));
    const hex = Array.from(seed, (x) => x.toString(16).padStart(2, "0")).join("");
    expect(parseMlDsaSeed(bytesToB64(seed))).toEqual(seed);
    expect(parseMlDsaSeed(hex + "\n")).toEqual(seed);
    expect(() => parseMlDsaSeed(bytesToB64(new Uint8Array(31)))).toThrow(/32 bytes/);
  });

  it("noble signatures interoperate with rcan-ts verifyMlDsa (pure mode, empty context)", async () => {
    const keys = await mlDsaKeysFromSeed(bytesToB64(crypto.getRandomValues(new Uint8Array(32))));
    const sig = mlDsaSign(keys.secretKey, msg);
    expect(verifyMlDsa(keys.publicKey, msg, sig)).toBe(true);
    expect(mlDsaVerify(keys.publicKey, msg, sig)).toBe(true);
  });
});

describe("verifyDetached policy", () => {
  it("accepts a hybrid signature when both halves verify", async () => {
    const s = hybridSigner();
    const r = await verifyDetached({ alg: "pqc-hybrid-v1", value: s.signHybrid(msg), msg, ed25519: { raw: s.edPub }, mlDsaPub: s.mlPub });
    expect(r).toEqual({ ok: true, profile: "pqc-hybrid-v1" });
  });

  it("rejects a hybrid signature with a broken ML-DSA half", async () => {
    const s = hybridSigner();
    const other = hybridSigner();
    const v = encodeHybridDetached(s.signEdRaw(msg), other.signMl(msg));
    const r = await verifyDetached({ value: v, msg, ed25519: { raw: s.edPub }, mlDsaPub: s.mlPub });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toBe("bad_signature");
  });

  it("rejects a hybrid signature with a broken Ed25519 half", async () => {
    const s = hybridSigner();
    const other = hybridSigner();
    const v = encodeHybridDetached(other.signEdRaw(msg), s.signMl(msg));
    const r = await verifyDetached({ value: v, msg, ed25519: { raw: s.edPub }, mlDsaPub: s.mlPub });
    expect(r.ok).toBe(false);
  });

  it("rejects a hybrid signature when no ML-DSA key is on record", async () => {
    const s = hybridSigner();
    const r = await verifyDetached({ value: s.signHybrid(msg), msg, ed25519: { raw: s.edPub }, mlDsaPub: null });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toBe("no_pq_key");
  });

  it("accepts a legacy Ed25519 signature from a signer with no ML-DSA key, labelled ed25519", async () => {
    const s = hybridSigner();
    const r = await verifyDetached({ alg: "Ed25519", value: s.signEd(msg), msg, ed25519: { raw: s.edPub } });
    expect(r).toEqual({ ok: true, profile: "ed25519" });
  });

  it("DOWNGRADE: rejects Ed25519-only from a signer whose key has an ML-DSA half", async () => {
    const s = hybridSigner();
    const r = await verifyDetached({ alg: "Ed25519", value: s.signEd(msg), msg, ed25519: { raw: s.edPub }, mlDsaPub: s.mlPub });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toBe("downgrade");
  });

  it("DOWNGRADE: stripping the ML-DSA half off a real hybrid value does not verify", async () => {
    const s = hybridSigner();
    const parts = parseHybridDetached(s.signHybrid(msg))!;
    const stripped = bytesToB64(parts.ed25519);
    const r = await verifyDetached({ alg: "Ed25519", value: stripped, msg, ed25519: { raw: s.edPub }, mlDsaPub: s.mlPub });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toBe("downgrade");
  });

  it("rejects an alg/value mismatch", async () => {
    const s = hybridSigner();
    const r1 = await verifyDetached({ alg: "pqc-hybrid-v1", value: s.signEd(msg), msg, ed25519: { raw: s.edPub }, mlDsaPub: s.mlPub });
    const r2 = await verifyDetached({ alg: "Ed25519", value: s.signHybrid(msg), msg, ed25519: { raw: s.edPub }, mlDsaPub: s.mlPub });
    const r3 = await verifyDetached({ alg: "RS256", value: s.signEd(msg), msg, ed25519: { raw: s.edPub } });
    expect([r1.ok, r2.ok, r3.ok]).toEqual([false, false, false]);
  });
});

describe("ML-DSA-65 cost (Workers CPU budget)", () => {
  it("measures keygen-from-seed, sign and verify time", async () => {
    const N = 20;
    const seed = crypto.getRandomValues(new Uint8Array(32));
    // Warm up the JIT so the means reflect steady state, as on a reused isolate.
    { const w = ml_dsa65.keygen(seed); ml_dsa65.verify(ml_dsa65.sign(msg, w.secretKey), msg, w.publicKey); }
    let t = performance.now();
    let kp = ml_dsa65.keygen(seed);
    for (let i = 1; i < N; i++) kp = ml_dsa65.keygen(seed);
    const keygenMs = (performance.now() - t) / N;

    const m = new TextEncoder().encode(JSON.stringify({ entry: "x".repeat(512), transparency_log_index: 1 }));
    const sigs: Uint8Array[] = [];
    t = performance.now();
    for (let i = 0; i < N; i++) sigs.push(ml_dsa65.sign(m, kp.secretKey));
    const signMs = (performance.now() - t) / N;

    t = performance.now();
    for (const sg of sigs) expect(ml_dsa65.verify(sg, m, kp.publicKey)).toBe(true);
    const verifyMs = (performance.now() - t) / N;

    // Printed for the PR; the numbers come from whatever machine runs the suite.
    console.log(`ML-DSA-65 (@noble/post-quantum) mean of ${N}: keygen ${keygenMs.toFixed(2)} ms, sign ${signMs.toFixed(2)} ms, verify ${verifyMs.toFixed(2)} ms`);
    // Loose ceilings: a regression guard, not a benchmark. Workers paid plans
    // allow 30 s CPU per request by default; free is 10 ms. One root log
    // signature is a single sign per request.
    expect(signMs).toBeLessThan(500);
    expect(verifyMs).toBeLessThan(200);
  });
});
