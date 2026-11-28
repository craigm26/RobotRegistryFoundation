import { describe, it, expect, vi } from "vitest";
import { onRequest as keysAlias } from "./[kid].js";
import { onRequest as apiFallback } from "../../[[fallback]].js";

describe("/api/v2/keys/[kid] alias and /api/* fallback", () => {
  it("delegates /api/v2/keys/[kid] to /v2/keys/[kid] (404 JSON on unknown kid)", async () => {
    const env = {
      RRF_KV: {
        list: vi.fn(async () => ({ keys: [] })),
        get: vi.fn(async () => null),
      } as unknown as KVNamespace,
    };
    const res = await keysAlias({
      request: new Request("https://robotregistryfoundation.org/api/v2/keys/missing-kid"),
      env,
      params: { kid: "missing-kid" },
    } as any);
    expect(res.status).toBe(404);
    const body = await res.json() as any;
    expect(body.error).toMatch(/not registered/i);
  });

  it("returns JSON 404 on unknown /api/* paths", async () => {
    const res = await apiFallback({
      request: new Request("https://robotregistryfoundation.org/api/v2/nonexistent"),
    } as any);
    expect(res.status).toBe(404);
    expect(res.headers.get("Content-Type")).toContain("application/json");
    const body = await res.json() as any;
    expect(body.error).toBe("Not found");
    expect(body.v2_base).toBe("https://robotregistryfoundation.org/v2/");
  });
});
