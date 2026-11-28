/**
 * Fallback handler for unknown /api/* routes — returns a JSON 404 instead of
 * falling through to static HTML.
 */

export const onRequest: PagesFunction = async ({ request }) => {
  const pathname = new URL(request.url).pathname;
  return new Response(
    JSON.stringify({
      error: "Not found",
      path: pathname,
      v2_base: "https://robotregistryfoundation.org/v2/",
      docs: "https://robotregistryfoundation.org/api/",
    }),
    {
      status: 404,
      headers: { "Content-Type": "application/json" },
    },
  );
};
