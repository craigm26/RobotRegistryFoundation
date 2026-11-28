/**
 * GET /r/:rrn — Canonical short resolver for Robot Registration Numbers (rcan-spec#243).
 *
 * - Validates RRN format (RRN-XXXXXXXXXXXX); returns 400 on invalid format.
 * - Looks up `robot:${rrn}` in KV; returns a real HTTP 404 (JSON or HTML) if absent.
 * - When found:
 *     - If caller prefers `application/json`, redirects (302) to `/v2/robots/${rrn}`.
 *     - Otherwise redirects (302) to `/registry/entity/?type=robot&id=${rrn}`.
 */

import { isValidId } from "../v2/_lib/id.js";

export interface Env {
  RRF_KV: KVNamespace;
}

function prefersJson(request: Request): boolean {
  const accept = (request.headers.get("Accept") ?? "").toLowerCase();
  return accept.includes("application/json") && !accept.includes("text/html");
}

function html404(rrn: string): Response {
  const safe = rrn.replace(/[<>&"']/g, "");
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Robot Not Found | Robot Registry Foundation</title>
</head>
<body>
  <main>
    <h1>404 — Robot Not Found</h1>
    <p>No registered robot was found for <code>${safe}</code>.</p>
    <p><a href="/registry/">Browse the registry</a></p>
  </main>
</body>
</html>`;
  return new Response(html, {
    status: 404,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}

export const onRequest: PagesFunction<Env, "rrn"> = async ({ request, env, params }) => {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response(JSON.stringify({ error: "Method not allowed" }), {
      status: 405,
      headers: { "Content-Type": "application/json" },
    });
  }

  const rrn = String(params.rrn ?? "");
  if (!isValidId(rrn, "RRN")) {
    return new Response(JSON.stringify({ error: "Invalid RRN format", rrn }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }

  const stored = await env.RRF_KV.get(`robot:${rrn}`, "text");
  if (!stored) {
    if (prefersJson(request)) {
      return new Response(JSON.stringify({ error: "Robot not found", rrn }), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      });
    }
    return html404(rrn);
  }

  const location = prefersJson(request)
    ? `/v2/robots/${encodeURIComponent(rrn)}`
    : `/registry/entity/?type=robot&id=${encodeURIComponent(rrn)}`;

  return new Response(null, {
    status: 302,
    headers: { Location: location },
  });
};
