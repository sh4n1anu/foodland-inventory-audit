import {
  bootstrapAdmin,
  changePassword,
  createUser,
  currentSession,
  listUsers,
  login,
  logout,
  methodNotAllowed,
  notFound,
  setUserActive,
  setupStatus,
} from "./auth.js";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/api/")) {
      try {
        return await handleApi(request, env, url);
     } catch (error) {
  console.error("Foodland API error:", error);
  const detail = error instanceof Error ? error.message : String(error);
  return jsonResponse({
    ok: false,
    message: "Development diagnostic: " + detail
  }, 500);
}
    }

    return env.ASSETS.fetch(request);
  },
};

async function handleApi(request, env, url) {
  if (!env.DB) {
    return jsonResponse({ ok: false, service: "foodland-api", message: "D1 binding DB is not configured for this environment." }, 503);
  }

  if (url.pathname === "/api/health") {
    if (request.method !== "GET") return methodNotAllowed("GET");
    const result = await env.DB.prepare("SELECT 1 AS ok").first();
    return jsonResponse({
      ok: result?.ok === 1,
      service: "foodland-api",
      database: result?.ok === 1 ? "connected" : "check-failed",
    }, result?.ok === 1 ? 200 : 503);
  }

  if (url.pathname === "/api/setup/status") {
    if (request.method !== "GET") return methodNotAllowed("GET");
    return setupStatus(env);
  }

  if (url.pathname === "/api/setup/admin") {
    if (request.method !== "POST") return methodNotAllowed("POST");
    return bootstrapAdmin(request, env, url);
  }

  if (url.pathname === "/api/auth/login") {
    if (request.method !== "POST") return methodNotAllowed("POST");
    return login(request, env, url);
  }

  if (url.pathname === "/api/auth/me") {
    if (request.method !== "GET") return methodNotAllowed("GET");
    return currentSession(request, env);
  }

  if (url.pathname === "/api/auth/logout") {
    if (request.method !== "POST") return methodNotAllowed("POST");
    return logout(request, env, url);
  }

  if (url.pathname === "/api/auth/change-password") {
    if (request.method !== "POST") return methodNotAllowed("POST");
    return changePassword(request, env, url);
  }

  if (url.pathname === "/api/admin/users") {
    if (request.method === "GET") return listUsers(request, env);
    if (request.method === "POST") return createUser(request, env, url);
    return methodNotAllowed("GET, POST");
  }

  const userStatusMatch = url.pathname.match(/^\/api\/admin\/users\/([^/]+)\/status$/);
  if (userStatusMatch) {
    if (request.method !== "PATCH") return methodNotAllowed("PATCH");
    return setUserActive(request, env, url, decodeURIComponent(userStatusMatch[1]));
  }

  return notFound();
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, max-age=0",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      ...extraHeaders,
    },
  });
}
