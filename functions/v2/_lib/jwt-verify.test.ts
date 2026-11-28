import { describe, it, expect, vi } from "vitest";
import { verifyM2mTrustedJwt } from "./jwt-verify.js";

function makeEnv(initial: Record<string, string> = {}, rootPubkey?: string) {
  const store: Record<string, string> = { ...initial };
  return {
    RRF_KV: {
      get: vi.fn(async (k: string) => store[k] ?? null),
      put: vi.fn(),
      list: vi.fn(),
      delete: vi.fn(),
    } as unknown as KVNamespace,
    ...(rootPubkey !== undefined ? { RRF_ROOT_PUBKEY: rootPubkey } : {}),
  };
}

describe("verifyM2mTrustedJwt", () => {
  it("rejects with 401 when Authorization header is missing", async () => {
    const env = makeEnv();
    const req = new Request("https://rrf.rcan.dev/v2/compliance-bundle", {
      method: "POST",
    });
    const r = await verifyM2mTrustedJwt(env, req, "RRN-000000000001");
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.status).toBe(401);
      expect(r.error).toMatch(/Bearer/);
    }
  });

  it("rejects with 401 when Authorization scheme is not Bearer", async () => {
    const env = makeEnv();
    const req = new Request("https://rrf.rcan.dev/v2/compliance-bundle", {
      method:  "POST",
      headers: { Authorization: "Basic dXNlcjpwYXNz" },
    });
    const r = await verifyM2mTrustedJwt(env, req, "RRN-000000000001");
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.status).toBe(401);
      expect(r.error).toMatch(/Bearer/);
    }
  });

  it("returns 401 or 500 when RRF root pubkey is not provisioned", async () => {
    // No KV entry, no env fallback. Token shape doesn't matter — but we provide
    // a syntactically valid 3-part JWT so failure is from missing pubkey, not
    // from token parsing.
    const env = makeEnv();
    const fakeJwt = [
      btoa(JSON.stringify({ alg: "EdDSA", typ: "JWT" })).replace(/=/g, ""),
      btoa(JSON.stringify({ iss: "rrf.rcan.dev", rrf_sig: "AAAA" })).replace(/=/g, ""),
      "AAAA",
    ].join(".");
    const req = new Request("https://rrf.rcan.dev/v2/compliance-bundle", {
      method:  "POST",
      headers: { Authorization: `Bearer ${fakeJwt}` },
    });
    const r = await verifyM2mTrustedJwt(env, req, "RRN-000000000001");
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect([401, 500]).toContain(r.status);
    }
  });

  it("rejects malformed JWTs (not 3 parts) with 401", async () => {
    const env = makeEnv();
    const req = new Request("https://rrf.rcan.dev/v2/compliance-bundle", {
      method:  "POST",
      headers: { Authorization: "Bearer not-a-jwt" },
    });
    const r = await verifyM2mTrustedJwt(env, req, "RRN-000000000001");
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.status).toBe(401);
      expect(r.error).toMatch(/3 parts|Invalid JWT/);
    }
  });

  it("rejects when JWT signature does not verify against the configured pubkey", async () => {
    // Provide a real-shaped (but unrelated) Ed25519 SPKI public key so the import
    // succeeds; the signature itself will then fail to verify against arbitrary bytes.
    const realSpkiB64 =
      "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
    const env = makeEnv({
      "rrf:root:pubkey": `-----BEGIN PUBLIC KEY-----\n${realSpkiB64}\n-----END PUBLIC KEY-----\n`,
    });
    const fakeJwt = [
      btoa(JSON.stringify({ alg: "EdDSA", typ: "JWT" })).replace(/=/g, ""),
      btoa(JSON.stringify({
        iss:         "rrf.rcan.dev",
        exp:         Math.floor(Date.now() / 1000) + 3600,
        rcan_scopes: ["fleet.trusted"],
        fleet_rrns:  ["RRN-000000000001"],
        rrf_sig:     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      })).replace(/=/g, ""),
      "AAAA",
    ].join(".");
    const req = new Request("https://rrf.rcan.dev/v2/compliance-bundle", {
      method:  "POST",
      headers: { Authorization: `Bearer ${fakeJwt}` },
    });
    const r = await verifyM2mTrustedJwt(env, req, "RRN-000000000001");
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.status).toBe(401);
      expect(r.error).toMatch(/signature verification failed/i);
    }
  });

  async function mintSignedJwt(payload: Record<string, unknown>) {
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]) as CryptoKeyPair;
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
    const pem = `-----BEGIN PUBLIC KEY-----\n${btoa(String.fromCharCode(...spki))}\n-----END PUBLIC KEY-----\n`;
    const toB64Url = (u8: Uint8Array) =>
      btoa(String.fromCharCode(...u8)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const enc = new TextEncoder();
    const h = toB64Url(enc.encode(JSON.stringify({ alg: "EdDSA", typ: "JWT" })));
    const p = toB64Url(enc.encode(JSON.stringify(payload)));
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, enc.encode(`${h}.${p}`)));
    return { jwt: `${h}.${p}.${toB64Url(sig)}`, pem };
  }

  it("accepts a valid non-revoked JWT and rejects revoked sub or jti with 401", async () => {
    const claims = {
      iss: "rrf.rcan.dev",
      sub: "orch-abc1234567890123",
      jti: "jti-unique-001",
      exp: Math.floor(Date.now() / 1000) + 3600,
      rcan_scopes: ["fleet.trusted"],
      fleet_rrns: ["RRN-000000000001"],
    };
    const { jwt, pem } = await mintSignedJwt(claims);
    const req = () => new Request("https://robotregistryfoundation.org/v2/compliance-bundle", {
      method: "GET",
      headers: { Authorization: `Bearer ${jwt}` },
    });

    const okRes = await verifyM2mTrustedJwt(makeEnv({ "rrf:root:pubkey": pem }), req(), "RRN-000000000001");
    expect(okRes.ok).toBe(true);

    const revSubEnv = makeEnv({
      "rrf:root:pubkey": pem,
      revocations: JSON.stringify({ revoked_orchestrators: ["orch-abc1234567890123"], revoked_jtis: [] }),
    });
    const revSub = await verifyM2mTrustedJwt(revSubEnv, req(), "RRN-000000000001");
    expect(revSub.ok).toBe(false);
    if (!revSub.ok) {
      expect(revSub.status).toBe(401);
      expect(revSub.error).toMatch(/revoked/i);
    }

    const revJtiEnv = makeEnv({
      "rrf:root:pubkey": pem,
      revocations: JSON.stringify({ revoked_orchestrators: [], revoked_jtis: ["jti-unique-001"] }),
    });
    const revJti = await verifyM2mTrustedJwt(revJtiEnv, req(), "RRN-000000000001");
    expect(revJti.ok).toBe(false);
    if (!revJti.ok) {
      expect(revJti.status).toBe(401);
      expect(revJti.error).toMatch(/revoked/i);
    }
  });
});
