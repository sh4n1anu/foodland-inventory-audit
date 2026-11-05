/**
 * Foodland Inventory Audit - Cloudflare Worker entry point
 * Initial integration milestone: route /api/* through the Worker and
 * serve the existing website from the public/ directory.
 *
 * The only API implemented at this stage is a non-sensitive health check.
 * Business APIs and authentication will be added after the preview is verified.
 */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/api/")) {
      return handleApi(request, env, url);
    }

    // Static files (including /) are served from ./public by Cloudflare.
    return env.ASSETS.fetch(request);
  },
};

async function handleApi(request, env, url) {
  if (url.pathname === "/api/health") {
    if (request.method !== "GET") {
      return jsonResponse({ ok: false, message: "Method not allowed." }, 405, {
        Allow: "GET",
      });
    }

    if (!env.DB) {
      return jsonResponse(
        { ok: false, service: "foodland-api", message: "D1 binding DB is not configured for this environment." },
        503,
      );
    }

    try {
      const result = await env.DB.prepare("SELECT 1 AS ok").first();
      return jsonResponse({
        ok: result?.ok === 1,
        service: "foodland-api",
        database: result?.ok === 1 ? "connected" : "check-failed",
      });
    } catch (error) {
      console.error("D1 health check failed:", error);
      return jsonResponse(
        { ok: false, service: "foodland-api", message: "Database connectivity check failed." },
        503,
      );
    }
  }

  return jsonResponse({ ok: false, message: "API endpoint not found." }, 404);
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}
