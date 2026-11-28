import { describe, it, expect } from "vitest";
import { onRequest } from "./crypto-profiles.js";

describe("GET /v2/crypto-profiles (RRF#77)", () => {
  it("lists pqc-hybrid-v1 as current and ed25519 as legacy", async () => {
    const res = await onRequest({
      request: new Request("https://robotregistryfoundation.org/v2/crypto-profiles"),
    } as any);
    expect(res.status).toBe(200);
    const body = await res.json() as { profiles: Array<{ name: string; status: string }> };
    const hybrid = body.profiles.find((p) => p.name === "pqc-hybrid-v1");
    const ed = body.profiles.find((p) => p.name === "ed25519");
    expect(hybrid?.status).toBe("current");
    expect(ed?.status).toBe("legacy");
  });
});
