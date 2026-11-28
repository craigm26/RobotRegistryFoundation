import { describe, it, expect, vi } from "vitest";
import { onRequestPost } from "./transfer.js";
import { signBodyWithFixtureKp, fixturePublisher } from "./_test-helpers.js";
import { signBody, generateMlDsaKeypair } from "rcan-ts";
import { makeTestKeypair } from "../../_lib/test-helpers.js";

const RPN = "RPN-000000000001";

function makeEnv() {
  const record = {
    rpn: RPN,
    package_type: "actuator",
    name: "feetech-arm",
    versions: [{ version: "1.0.0", released_at: "2026-05-09T00:00:00Z" }],
    publisher: fixturePublisher,
    registered_at: "2026-05-09T00:00:00Z",
    status: "active",
  };
  const store: Record<string, string> = {
    [`package:${RPN}`]: JSON.stringify(record),
  };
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

async function makeCosignedTransfer(overrides: { rpn?: string; action?: string } = {}) {
  const newKp = await makeTestKeypair();
  const pqPubB64 = btoa(String.fromCharCode(...newKp.mlDsa.publicKey));
  const edPubB64 = btoa(String.fromCharCode(...newKp.ed25519Public));
  const pqKid = "newkid01";
  const payload = {
    rpn: overrides.rpn ?? RPN,
    action: overrides.action ?? "transfer",
    new_pq_signing_pub: pqPubB64,
    new_pq_kid: pqKid,
    new_ed25519_pub: edPubB64,
  };
  const by_old_key = await signBodyWithFixtureKp(payload);
  const by_new_key = await signBody(newKp.mlDsa, payload, {
    ed25519Secret: newKp.ed25519Secret,
    ed25519Public: newKp.ed25519Public,
  });
  return { pqPubB64, pqKid, edPubB64, payload, body: { by_old_key, by_new_key } };
}

function makeReq(body: unknown): Request {
  return new Request(`https://x/v2/packages/${RPN}/transfer`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

describe("POST /v2/packages/[rpn]/transfer", () => {
  it("404 when RPN doesn't exist", async () => {
    const env = makeEnv();
    delete env.__store[`package:${RPN}`];
    const { body } = await makeCosignedTransfer();
    const res = await onRequestPost({ request: makeReq(body), env, params: { rpn: RPN } } as any);
    expect(res.status).toBe(404);
  });

  it("rejects unsigned / single-envelope body (400)", async () => {
    const env = makeEnv();
    const { body } = await makeCosignedTransfer();
    const res = await onRequestPost({
      request: makeReq(body.by_old_key), // missing by_new_key co-sign
      env, params: { rpn: RPN },
    } as any);
    expect(res.status).toBe(400);
  });

  it("rejects sig from non-current-owner (400)", async () => {
    const env = makeEnv();
    const { body, payload } = await makeCosignedTransfer();
    const altKp = generateMlDsaKeypair();
    const { readFileSync } = await import("node:fs");
    const { resolve, dirname } = await import("node:path");
    const { fileURLToPath } = await import("node:url");
    const __dir = dirname(fileURLToPath(import.meta.url));
    const fx = JSON.parse(readFileSync(resolve(__dir, "../../../_lib/fixtures/package-fixture.json"), "utf8"));
    const b64Decode = (b64: string) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
    const fakeOld = await signBody(altKp, payload, {
      ed25519Secret: b64Decode(fx.keypair.ed25519_sec_b64),
      ed25519Public: b64Decode(fx.keypair.ed25519_pub_b64),
    });
    const res = await onRequestPost({
      request: makeReq({ by_old_key: fakeOld, by_new_key: body.by_new_key }),
      env, params: { rpn: RPN },
    } as any);
    expect(res.status).toBe(400);
  });

  it("rejects cross-RPN replay (400)", async () => {
    const env = makeEnv();
    const { body } = await makeCosignedTransfer({ rpn: "RPN-000000000002" });
    const res = await onRequestPost({ request: makeReq(body), env, params: { rpn: RPN } } as any);
    expect(res.status).toBe(400);
  });

  it("rotates publisher key on valid co-signed transfer (200)", async () => {
    const env = makeEnv();
    const { pqPubB64, pqKid, edPubB64, body } = await makeCosignedTransfer();
    const res = await onRequestPost({ request: makeReq(body), env, params: { rpn: RPN } } as any);
    expect(res.status).toBe(200);
    const stored = JSON.parse(env.__store[`package:${RPN}`]);
    expect(stored.publisher.pq_signing_pub).toBe(pqPubB64);
    expect(stored.publisher.pq_kid).toBe(pqKid);
    expect(stored.publisher.ed25519_pub).toBe(edPubB64);
  });

  it("400 on revoked package", async () => {
    const env = makeEnv();
    const rec = JSON.parse(env.__store[`package:${RPN}`]);
    rec.status = "revoked";
    env.__store[`package:${RPN}`] = JSON.stringify(rec);
    const { body } = await makeCosignedTransfer();
    const res = await onRequestPost({ request: makeReq(body), env, params: { rpn: RPN } } as any);
    expect(res.status).toBe(400);
  });
});
