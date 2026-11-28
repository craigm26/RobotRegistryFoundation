import { describe, it, expect, vi } from "vitest";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { onRequestGet, onRequestPost } from "./register.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const fx = JSON.parse(
  readFileSync(resolve(__dirname, "../../_lib/fixtures/register-fixture.json"), "utf8"),
);

function makeEnv() {
  const store: Record<string, string> = {};
  // nextId counter — incremented by nextId() helper. Start at 41 so next mint is RRN-000000000042.
  store["counter:RRN"] = "41";
  return {
    RRF_KV: {
      get: vi.fn(async (k: string) => store[k] ?? null),
      put: vi.fn(async (k: string, v: string) => { store[k] = v; }),
      list: vi.fn(),
      delete: vi.fn(),
    },
    __store: store,
  };
}

function makePost(body: unknown): Request {
  return new Request("https://x/v2/robots/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

describe("POST /v2/robots/register — signing enforcement (RCAN 3.0 §2.2)", () => {
  it("rejects unsigned body (400)", async () => {
    const env = makeEnv();
    const res = await onRequestPost({
      request: makePost({
        name: "x", manufacturer: "y", model: "z",
        firmware_version: "1.0", rcan_version: "3.0",
      }),
      env,
    } as any);
    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.error).toMatch(/unsigned/i);
  });

  it("rejects missing sig.ml_dsa (400)", async () => {
    const env = makeEnv();
    const body = { ...fx.http_body, sig: { ed25519: "x", ed25519_pub: "y" } };
    const res = await onRequestPost({ request: makePost(body), env } as any);
    expect(res.status).toBe(400);
  });

  it("rejects tampered ml_dsa signature (400)", async () => {
    const env = makeEnv();
    const body = {
      ...fx.http_body,
      sig: { ...fx.http_body.sig, ml_dsa: "AAAA" + fx.http_body.sig.ml_dsa.slice(4) },
    };
    const res = await onRequestPost({ request: makePost(body), env } as any);
    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.error).toMatch(/verification/i);
  });

  it("rejects tampered body field (400) — sig valid over original body only", async () => {
    const env = makeEnv();
    const body = { ...fx.http_body, manufacturer: "evil-corp" };
    const res = await onRequestPost({ request: makePost(body), env } as any);
    expect(res.status).toBe(400);
  });

  it("accepts a valid signed body and mints RRN (201)", async () => {
    const env = makeEnv();
    const res = await onRequestPost({ request: makePost(fx.http_body), env } as any);
    expect(res.status).toBe(201);
    const json = await res.json();
    expect(json.rrn).toMatch(/^RRN-\d{12}$/);
    expect(json.record_url).toContain("robotregistryfoundation.org");
  });

  it("new records default verification_status to 'unverified'", async () => {
    const env = makeEnv();
    const res = await onRequestPost({ request: makePost(fx.http_body), env } as any);
    expect(res.status).toBe(201);
    const json = await res.json();
    const rrn = json.rrn;

    // Read the stored record from KV
    const stored = JSON.parse(env.__store[`robot:${rrn}`]);
    expect(stored.verification_status).toBe("unverified");
  });
});

describe("POST /v2/robots/register — RCAN Appendix C assurance fields", () => {
  it("rejects A3 without a third-party evidence URL (400)", async () => {
    const res = await onRequestPost({ request: makePost({ ...fx.http_body, assurance_level: "A3" }), env: makeEnv() } as any);
    expect(res.status).toBe(400);
    expect(((await res.json()) as any).error).toMatch(/A3 requires assurance_evidence_url/);
  });

  it("rejects an L-level in assurance_level (400)", async () => {
    const res = await onRequestPost({ request: makePost({ ...fx.http_body, assurance_level: "L3" }), env: makeEnv() } as any);
    expect(res.status).toBe(400);
  });

  it("assurance fields are covered by the signature: adding one after signing fails verification", async () => {
    const res = await onRequestPost({ request: makePost({ ...fx.http_body, assurance_level: "A1" }), env: makeEnv() } as any);
    expect(res.status).toBe(400);
    expect(((await res.json()) as any).error).toMatch(/Signature verification failed/);
  });
});

describe("GET /v2/robots/register — api_key redaction", () => {
  it("strips api_key from every robot record in the list response", async () => {
    const store: Record<string, string> = {
      "robot:RRN-000000000001": JSON.stringify({
        rrn: "RRN-000000000001",
        name: "bob",
        api_key: "super-secret-api-key-1",
      }),
      "robot:RRN-000000000002": JSON.stringify({
        rrn: "RRN-000000000002",
        name: "rover",
        api_key: "super-secret-api-key-2",
      }),
    };
    const env = {
      RRF_KV: {
        list: vi.fn(async () => ({
          keys: Object.keys(store).map((name) => ({ name })),
        })),
        get: vi.fn(async (k: string) => store[k] ?? null),
      },
    };
    const res = await onRequestGet({ env } as any);
    expect(res.status).toBe(200);
    const body = await res.json() as { robots: Array<Record<string, unknown>>; total: number };
    expect(body.total).toBe(2);
    for (const robot of body.robots) {
      expect(robot.api_key).toBeUndefined();
    }
    expect(JSON.stringify(body)).not.toContain("super-secret-api-key");
  });
});
