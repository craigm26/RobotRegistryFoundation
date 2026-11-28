import { describe, it, expect, vi } from "vitest";
import { onRequest } from "./[rrn].js";

const RRN = "RRN-000000000011";

function makeEnv(store: Record<string, string> = {}) {
  return {
    RRF_KV: {
      get: vi.fn(async (k: string) => store[k] ?? null),
      put: vi.fn(),
      list: vi.fn(),
      delete: vi.fn(),
    } as unknown as KVNamespace,
  };
}

describe("GET /r/[rrn]", () => {
  it("returns 400 for malformed RRN", async () => {
    const res = await onRequest({
      request: new Request("https://robotregistryfoundation.org/r/not-valid"),
      env: makeEnv(),
      params: { rrn: "not-valid" },
    } as any);
    expect(res.status).toBe(400);
  });

  it("returns real HTTP 404 HTML for unknown RRN (browser Accept)", async () => {
    const res = await onRequest({
      request: new Request(`https://robotregistryfoundation.org/r/${RRN}`, {
        headers: { Accept: "text/html,application/xhtml+xml" },
      }),
      env: makeEnv(),
      params: { rrn: RRN },
    } as any);
    expect(res.status).toBe(404);
    expect(res.headers.get("Content-Type")).toContain("text/html");
  });

  it("returns real HTTP 404 JSON for unknown RRN (application/json Accept)", async () => {
    const res = await onRequest({
      request: new Request(`https://robotregistryfoundation.org/r/${RRN}`, {
        headers: { Accept: "application/json" },
      }),
      env: makeEnv(),
      params: { rrn: RRN },
    } as any);
    expect(res.status).toBe(404);
    expect(res.headers.get("Content-Type")).toContain("application/json");
  });

  it("redirects browser callers (302) to /registry/entity/?type=robot&id=<RRN>", async () => {
    const env = makeEnv({ [`robot:${RRN}`]: JSON.stringify({ rrn: RRN, name: "Bob" }) });
    const res = await onRequest({
      request: new Request(`https://robotregistryfoundation.org/r/${RRN}`, {
        headers: { Accept: "text/html" },
      }),
      env,
      params: { rrn: RRN },
    } as any);
    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe(`/registry/entity/?type=robot&id=${RRN}`);
  });

  it("redirects JSON callers (302) to /v2/robots/<RRN>", async () => {
    const env = makeEnv({ [`robot:${RRN}`]: JSON.stringify({ rrn: RRN, name: "Bob" }) });
    const res = await onRequest({
      request: new Request(`https://robotregistryfoundation.org/r/${RRN}`, {
        headers: { Accept: "application/json" },
      }),
      env,
      params: { rrn: RRN },
    } as any);
    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe(`/v2/robots/${RRN}`);
  });
});
