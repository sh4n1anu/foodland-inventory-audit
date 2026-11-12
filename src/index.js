import {
  changePassword,
  createLoginChallenge,
  createUser,
  currentSession,
  listUsers,
  login,
  logout,
  methodNotAllowed,
  notFound,
  passwordMeta,
  setUserActive,
  setupStatus,
} from "./auth.js";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(request);
    try {
      return await handleApi(request, env, url);
    } catch (error) {
      console.error("Foodland API error:", error);
      return jsonResponse({ ok: false, message: "The server could not complete the request. No success was recorded." }, 500);
    }
  },
};

async function handleApi(request, env, url) {
  if (!env.DB) return jsonResponse({ ok: false, message: "D1 binding DB is not configured for this environment." }, 503);

  if (url.pathname === "/api/health") {
    if (request.method !== "GET") return methodNotAllowed("GET");
    const result = await env.DB.prepare("SELECT 1 AS ok").first();
    const authConfigured = /^[A-Za-z0-9_-]{43}$/.test(String(env.PASSWORD_PEPPER || ""));
    return jsonResponse({ ok: result?.ok === 1, service: "foodland-api", database: result?.ok === 1 ? "connected" : "check-failed", authenticationSecret: authConfigured ? "configured" : "missing" }, result?.ok === 1 ? 200 : 503);
  }
  if (url.pathname === "/api/setup/status") {
    if (request.method !== "GET") return methodNotAllowed("GET");
    return setupStatus(env);
  }
  if (url.pathname === "/api/setup/admin") {
    return jsonResponse({ ok: false, message: "Initial administrator provisioning is managed through the offline owner setup utility." }, 410);
  }
  if (url.pathname === "/api/auth/challenge") {
    if (request.method !== "POST") return methodNotAllowed("POST");
    return createLoginChallenge(request, env, url);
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
  if (url.pathname === "/api/auth/password-meta") {
    if (request.method !== "GET") return methodNotAllowed("GET");
    return passwordMeta(request, env);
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
