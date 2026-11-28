/**
 * Cross-origin reads of the public v2 API (2026-11-28).
 *
 * The registry is public data, but no response carried Access-Control-Allow-Origin, so a
 * page on another site (robotmd.dev's /robots/, graftrobotics.ai) could not read it in a
 * browser. GET and HEAD responses now carry `Access-Control-Allow-Origin: *`, and a
 * preflight for GET/HEAD is answered here.
 *
 * Deliberately narrow: no credentials (no Allow-Credentials, so browsers send no cookies),
 * and a preflight only allows the Accept and Content-Type headers, so a cross-origin page
 * cannot send an Authorization header. Writes (POST, PATCH, DELETE) are unchanged; their
 * OPTIONS requests go to the route as before.
 */

const READ_METHODS = new Set(["GET", "HEAD"]);

export const CORS_READ_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
  "Access-Control-Allow-Headers": "Accept, Content-Type",
  "Access-Control-Max-Age": "86400",
};

export async function withReadCors(request: Request, next: () => Promise<Response>): Promise<Response> {
  const method = request.method.toUpperCase();
  if (method === "OPTIONS") {
    const asked = (request.headers.get("Access-Control-Request-Method") || "").toUpperCase();
    if (READ_METHODS.has(asked)) return new Response(null, { status: 204, headers: CORS_READ_HEADERS });
    return next();
  }
  const res = await next();
  if (!READ_METHODS.has(method) || res.headers.has("Access-Control-Allow-Origin")) return res;
  const out = new Response(res.body, res);
  out.headers.set("Access-Control-Allow-Origin", "*");
  out.headers.append("Vary", "Origin");
  return out;
}

export const onRequest: PagesFunction = (ctx) => withReadCors(ctx.request, () => ctx.next());
