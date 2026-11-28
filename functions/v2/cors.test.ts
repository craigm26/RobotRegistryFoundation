import { describe, expect, it } from "vitest";
import { withReadCors } from "./_middleware";

const ok = () => Promise.resolve(new Response(JSON.stringify({ robots: [] }), { status: 200, headers: { "Content-Type": "application/json" } }));
const req = (method: string, headers: Record<string, string> = {}) =>
  new Request("https://robotregistryfoundation.org/v2/robots/register", { method, headers });

describe("public v2 reads are readable cross-origin", () => {
  it("GET gets Access-Control-Allow-Origin: * and keeps its body", async () => {
    const res = await withReadCors(req("GET", { Origin: "https://robotmd.dev" }), ok);
    expect(res.status).toBe(200);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(res.headers.get("Access-Control-Allow-Credentials")).toBeNull();
    expect(await res.json()).toEqual({ robots: [] });
  });

  it("a GET preflight is answered; it never allows Authorization", async () => {
    const res = await withReadCors(req("OPTIONS", { "Access-Control-Request-Method": "GET" }), ok);
    expect(res.status).toBe(204);
    expect(res.headers.get("Access-Control-Allow-Headers")).not.toMatch(/authorization/i);
  });

  it("writes are untouched: POST gets no CORS header, a POST preflight goes to the route", async () => {
    const post = await withReadCors(req("POST", {}), ok);
    expect(post.headers.get("Access-Control-Allow-Origin")).toBeNull();
    let reached = false;
    await withReadCors(req("OPTIONS", { "Access-Control-Request-Method": "POST" }), () => { reached = true; return ok(); });
    expect(reached).toBe(true);
  });
});
