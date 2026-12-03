import { describe, it, expect, vi } from "vitest";
import { signLogEntry } from "./rrf-log-sign.js";
import { canonicalJson } from "rcan-ts";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { verifyRrfLogSignature, CLASSICAL_ONLY_NOTE, logSignatureMeta } from "./rrf-log-sign.js";
import { parseHybridDetached, pqKidOf } from "./pqc-hybrid.js";
import { onRequest as mldsaWellKnown } from "../../.well-known/rrf-root-mldsa-pubkey.json.js";
import { onRequest as keysRoute } from "../keys/[kid].js";

function makeEnv(initial: Record<string, string> = {}, secret?: string) {
  const store = { ...initial };
  return {
    ...(secret !== undefined ? { RRF_ROOT_PRIVKEY: secret } : {}),
    RRF_KV: {
      get: vi.fn(async (k: string) => store[k] ?? null),
      put: vi.fn(), list: vi.fn(), delete: vi.fn(),
    } as unknown as KVNamespace,
  };
}

async function mkRootKey(): Promise<{ priv_b64: string; pub_pem: string }> {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const privDer = await crypto.subtle.exportKey("pkcs8", (kp as CryptoKeyPair).privateKey);
  const pubDer = await crypto.subtle.exportKey("spki", (kp as CryptoKeyPair).publicKey);
  const b64 = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b)));
  return {
    priv_b64: b64(privDer),
    pub_pem: `-----BEGIN PUBLIC KEY-----\n${b64(pubDer)}\n-----END PUBLIC KEY-----\n`,
  };
}

describe("signLogEntry", () => {
  it("produces a valid Ed25519 signature over canonical entry bytes", async () => {
    const root = await mkRootKey();
    const env = makeEnv({
      "rrf:root:privkey": root.priv_b64,
      "rrf:root:pubkey": root.pub_pem,
    });
    const entry = {
      bundle_id: "bundle_test",
      rrn: "RRN-000000000002",
      transparency_log_index: 42,
    };
    const sig = await signLogEntry(env, entry);
    expect(sig.kid).toBe("rrf-root");
    expect(sig.alg).toBe("Ed25519");
    expect(sig.sig).toMatch(/^[A-Za-z0-9+/=]+$/);

    // Verify the signature against the entry's canonical bytes.
    const pub = await crypto.subtle.importKey(
      "spki",
      Uint8Array.from(atob(root.pub_pem.split("\n").slice(1, -2).join("")), c => c.charCodeAt(0)),
      { name: "Ed25519" }, false, ["verify"],
    );
    const sigBytes = Uint8Array.from(atob(sig.sig), c => c.charCodeAt(0));
    const canon = canonicalJson(entry);
    const ok = await crypto.subtle.verify("Ed25519", pub, sigBytes, canon);
    expect(ok).toBe(true);
  });

  it("throws when rrf:root:privkey is not configured", async () => {
    const env = makeEnv();
    await expect(signLogEntry(env, { bundle_id: "x" })).rejects.toThrow(/privkey not configured/i);
  });

  it("prefers the RRF_ROOT_PRIVKEY secret over the KV copy", async () => {
    const secretKey = await mkRootKey();
    const kvKey = await mkRootKey();
    const env = makeEnv({ "rrf:root:privkey": kvKey.priv_b64 }, secretKey.priv_b64);
    const entry = { bundle_id: "b" };
    const sig = await signLogEntry(env, entry);
    const pubOf = (pem: string) => crypto.subtle.importKey(
      "spki", Uint8Array.from(atob(pem.split("\n").slice(1, -2).join("")), c => c.charCodeAt(0)),
      { name: "Ed25519" }, false, ["verify"],
    );
    const sigBytes = Uint8Array.from(atob(sig.sig), c => c.charCodeAt(0));
    const canon = canonicalJson(entry);
    expect(await crypto.subtle.verify("Ed25519", await pubOf(secretKey.pub_pem), sigBytes, canon)).toBe(true);
    expect(await crypto.subtle.verify("Ed25519", await pubOf(kvKey.pub_pem), sigBytes, canon)).toBe(false);
    expect(env.RRF_KV.get).not.toHaveBeenCalled();
  });

  it("signs from the secret alone when KV has no copy", async () => {
    const root = await mkRootKey();
    const env = makeEnv({}, root.priv_b64);
    await expect(signLogEntry(env, { bundle_id: "x" })).resolves.toMatchObject({ kid: "rrf-root" });
  });

  it("falls back to KV when the secret is blank", async () => {
    const root = await mkRootKey();
    const env = makeEnv({ "rrf:root:privkey": root.priv_b64 }, "  ");
    await expect(signLogEntry(env, { bundle_id: "x" })).resolves.toMatchObject({ kid: "rrf-root" });
  });
});

// ---------------------------------------------------------------- pqc-hybrid-v1


function mkSeed(): { seedB64: string; pub: Uint8Array } {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  return { seedB64: btoa(String.fromCharCode(...seed)), pub: ml_dsa65.keygen(seed).publicKey };
}

describe("signLogEntry: pqc-hybrid-v1 root signing", () => {
  it("signs hybrid when RRF_ROOT_MLDSA_SEED is set; both halves verify over canonicalJson(entry)", async () => {
    const root = await mkRootKey();
    const ml = mkSeed();
    const env = { ...makeEnv({}, root.priv_b64), RRF_ROOT_MLDSA_SEED: ml.seedB64 };
    const entry = { bundle_id: "bundle_h", transparency_log_index: 7, logged_at: "2026-12-03T00:00:00.000Z" };
    const sig = await signLogEntry(env, entry);
    expect(sig.kid).toBe("rrf-root");
    expect(sig.alg).toBe("pqc-hybrid-v1");
    expect(sig.sig.startsWith("pqc-hybrid-v1.")).toBe(true);
    expect("pq_kid" in sig && sig.pq_kid).toBe(await pqKidOf(ml.pub));
    expect("note" in sig).toBe(false);

    const parts = parseHybridDetached(sig.sig)!;
    const canon = canonicalJson(entry);
    const edPub = await crypto.subtle.importKey(
      "spki", Uint8Array.from(atob(root.pub_pem.split("\n").slice(1, -2).join("")), c => c.charCodeAt(0)),
      { name: "Ed25519" }, false, ["verify"],
    );
    expect(await crypto.subtle.verify("Ed25519", edPub, parts.ed25519, canon)).toBe(true);
    expect(ml_dsa65.verify(parts.mlDsa, canon, ml.pub)).toBe(true);

    const v = await verifyRrfLogSignature(entry, sig, { ed25519Pem: root.pub_pem, mlDsaPub: ml.pub, hybridSince: "2026-12-02T00:00:00Z" });
    expect(v).toMatchObject({ ok: true, profile: "pqc-hybrid-v1" });
    expect(logSignatureMeta(sig)).toEqual({ rrf_log_signature_alg: "pqc-hybrid-v1" });
  });

  it("falls back to Ed25519 with a classical-only note when the seed is absent or blank", async () => {
    const root = await mkRootKey();
    for (const seed of [undefined, "", "   "]) {
      const env = { ...makeEnv({}, root.priv_b64), ...(seed === undefined ? {} : { RRF_ROOT_MLDSA_SEED: seed }) };
      const sig = await signLogEntry(env, { bundle_id: "x" });
      expect(sig.alg).toBe("Ed25519");
      expect("note" in sig && sig.note).toBe(CLASSICAL_ONLY_NOTE);
      expect(sig.sig).toMatch(/^[A-Za-z0-9+/=]+$/);
      expect(logSignatureMeta(sig)).toEqual({ rrf_log_signature_alg: "Ed25519", rrf_log_signature_note: CLASSICAL_ONLY_NOTE });
    }
  });

  it("throws on a malformed seed rather than silently signing classical-only", async () => {
    const root = await mkRootKey();
    const env = { ...makeEnv({}, root.priv_b64), RRF_ROOT_MLDSA_SEED: "not-a-seed" };
    await expect(signLogEntry(env, { bundle_id: "x" })).rejects.toThrow();
  });
});

describe("verifyRrfLogSignature: legacy entries and downgrade", () => {
  const since = "2026-12-03T00:00:00.000Z";

  it("verifies an old Ed25519-only entry (logged before hybrid_since) as classical-only", async () => {
    const root = await mkRootKey();
    const ml = mkSeed();
    const entry = { bundle_id: "old", logged_at: "2026-11-01T00:00:00.000Z" };
    const sig = await signLogEntry(makeEnv({}, root.priv_b64), entry);
    const v = await verifyRrfLogSignature(entry, sig, { ed25519Pem: root.pub_pem, mlDsaPub: ml.pub, hybridSince: since });
    expect(v).toEqual({ ok: true, profile: "ed25519", label: "classical signature only (Ed25519)" });
  });

  it("verifies an Ed25519-only entry when no ML-DSA root key is published", async () => {
    const root = await mkRootKey();
    const entry = { bundle_id: "pre", logged_at: "2026-12-10T00:00:00.000Z" };
    const sig = await signLogEntry(makeEnv({}, root.priv_b64), entry);
    const v = await verifyRrfLogSignature(entry, sig, { ed25519Pem: root.pub_pem });
    expect(v).toMatchObject({ ok: true, profile: "ed25519" });
  });

  it("REJECTS an Ed25519-only signature on an entry logged at or after hybrid_since", async () => {
    const root = await mkRootKey();
    const ml = mkSeed();
    const entry = { bundle_id: "new", logged_at: since };
    const sig = await signLogEntry(makeEnv({}, root.priv_b64), entry);
    const v = await verifyRrfLogSignature(entry, sig, { ed25519Pem: root.pub_pem, mlDsaPub: ml.pub, hybridSince: since });
    expect(v.ok).toBe(false);
  });

  it("REJECTS a hybrid signature with the ML-DSA half stripped (downgrade)", async () => {
    const root = await mkRootKey();
    const ml = mkSeed();
    const entry = { bundle_id: "strip", logged_at: "2026-12-04T00:00:00.000Z" };
    const sig = await signLogEntry({ ...makeEnv({}, root.priv_b64), RRF_ROOT_MLDSA_SEED: ml.seedB64 }, entry);
    const parts = parseHybridDetached(sig.sig)!;
    const stripped = { kid: "rrf-root", alg: "Ed25519", sig: btoa(String.fromCharCode(...parts.ed25519)) };
    const v = await verifyRrfLogSignature(entry, stripped, { ed25519Pem: root.pub_pem, mlDsaPub: ml.pub, hybridSince: since });
    expect(v.ok).toBe(false);
  });

  it("REJECTS every Ed25519-only signature when an ML-DSA root key is published without hybrid_since", async () => {
    const root = await mkRootKey();
    const ml = mkSeed();
    const entry = { bundle_id: "old", logged_at: "2026-01-01T00:00:00.000Z" };
    const sig = await signLogEntry(makeEnv({}, root.priv_b64), entry);
    const v = await verifyRrfLogSignature(entry, sig, { ed25519Pem: root.pub_pem, mlDsaPub: ml.pub });
    expect(v.ok).toBe(false);
  });

  it("REJECTS a hybrid entry whose content was changed after signing", async () => {
    const root = await mkRootKey();
    const ml = mkSeed();
    const entry = { bundle_id: "t", logged_at: "2026-12-04T00:00:00.000Z" };
    const sig = await signLogEntry({ ...makeEnv({}, root.priv_b64), RRF_ROOT_MLDSA_SEED: ml.seedB64 }, entry);
    const v = await verifyRrfLogSignature({ ...entry, bundle_id: "u" }, sig, { ed25519Pem: root.pub_pem, mlDsaPub: ml.pub, hybridSince: since });
    expect(v.ok).toBe(false);
  });
});

describe("root ML-DSA public key publication", () => {
  it("/.well-known/rrf-root-mldsa-pubkey.json publishes the key derived from the seed", async () => {
    const ml = mkSeed();
    const res = await mldsaWellKnown({
      request: new Request("https://x/.well-known/rrf-root-mldsa-pubkey.json"),
      env: { RRF_ROOT_MLDSA_SEED: ml.seedB64, RRF_ROOT_MLDSA_SINCE: "2026-12-03T00:00:00Z" },
    } as any);
    expect(res.status).toBe(200);
    const body = await res.json() as Record<string, unknown>;
    expect(body.alg).toBe("ML-DSA-65");
    expect(body.profile).toBe("pqc-hybrid-v1");
    expect(body.public_key_b64).toBe(btoa(String.fromCharCode(...ml.pub)));
    expect(body.pq_kid).toBe(await pqKidOf(ml.pub));
    expect(body.hybrid_since).toBe("2026-12-03T00:00:00.000Z");
    expect(JSON.stringify(body)).not.toContain(ml.seedB64);
  });

  it("/.well-known/rrf-root-mldsa-pubkey.json answers 404 with a note while the seed is absent", async () => {
    const res = await mldsaWellKnown({ request: new Request("https://x/"), env: {} } as any);
    expect(res.status).toBe(404);
    expect(((await res.json()) as { note: string }).note).toMatch(/Ed25519 only/);
  });

  it("/v2/keys/rrf-root returns both halves when the seed is set, Ed25519 only otherwise", async () => {
    const root = await mkRootKey();
    const ml = mkSeed();
    const base = makeEnv({ "rrf:root:pubkey": root.pub_pem });
    const res = await keysRoute({
      request: new Request("https://x/v2/keys/rrf-root"),
      env: { ...base, RRF_ROOT_MLDSA_SEED: ml.seedB64 },
      params: { kid: "rrf-root" },
    } as any);
    expect(res.status).toBe(200);
    const body = await res.json() as Record<string, unknown>;
    expect(body).toMatchObject({
      kid: "rrf-root", alg: "Ed25519", public_key_pem: root.pub_pem,
      pq_alg: "ML-DSA-65", pq_public_key_b64: btoa(String.fromCharCode(...ml.pub)),
      pq_kid: await pqKidOf(ml.pub), profile: "pqc-hybrid-v1",
    });

    const res2 = await keysRoute({
      request: new Request("https://x/v2/keys/rrf-root"), env: base, params: { kid: "rrf-root" },
    } as any);
    const body2 = await res2.json() as Record<string, unknown>;
    expect(body2).toMatchObject({ kid: "rrf-root", profile: "ed25519", pq_public_key_b64: null, pq_kid: null });
    expect(body2.note).toMatch(/classical signature only/);
  });
});
