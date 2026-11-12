const SESSION_COOKIE = "__Host-foodland_session";
const SESSION_TTL_SECONDS = 8 * 60 * 60;
const PBKDF2_ITERATIONS = 600_000;
const MAX_LOGIN_FAILURES = 5;
const LOCKOUT_MINUTES = 15;
const encoder = new TextEncoder();

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Invalid base64url value.");
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

function constantTimeEqual(left, right) {
  const a = left instanceof Uint8Array ? left : encoder.encode(String(left));
  const b = right instanceof Uint8Array ? right : encoder.encode(String(right));
  const length = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < length; i += 1) diff |= (a[i] || 0) ^ (b[i] || 0);
  return diff === 0;
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, max-age=0",
      "Pragma": "no-cache",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      ...headers,
    },
  });
}

function isSameOriginMutation(request, url) {
  const origin = request.headers.get("Origin");
  const contentType = request.headers.get("Content-Type") || "";
  return origin === url.origin && contentType.toLowerCase().includes("application/json");
}

async function readJson(request, maxBytes = 16_384) {
  const declaredLength = Number(request.headers.get("Content-Length") || 0);
  if (declaredLength > maxBytes) throw new Error("Request is too large.");
  const text = await request.text();
  if (encoder.encode(text).length > maxBytes) throw new Error("Request is too large.");
  try { return JSON.parse(text); }
  catch { throw new Error("Request body must be valid JSON."); }
}

function validateUsername(value) {
  return /^[a-zA-Z0-9._-]{3,32}$/.test(String(value || "").trim());
}

function validateDisplayName(value) {
  const name = String(value || "").trim();
  return name.length >= 2 && name.length <= 80;
}

function parsePasswordVerifier(storedHash) {
  const parts = String(storedHash || "").split("$");
  if (parts.length !== 3 || parts[0] !== "pbkdf2-hmac-sha256" || Number(parts[1]) !== PBKDF2_ITERATIONS) return null;
  try {
    const verifier = fromBase64Url(parts[2]);
    return verifier.length === 32 ? verifier : null;
  } catch { return null; }
}

function pepperBytes(env) {
  if (!env.PASSWORD_PEPPER) throw new Error("PASSWORD_PEPPER secret is not configured for this Worker environment.");
  const bytes = fromBase64Url(String(env.PASSWORD_PEPPER));
  if (bytes.length < 32) throw new Error("PASSWORD_PEPPER must decode to at least 32 random bytes.");
  return bytes;
}

async function verifierFromClientKey(env, derivedKeyText) {
  const derivedKey = fromBase64Url(String(derivedKeyText || ""));
  if (derivedKey.length !== 32) throw new Error("Invalid password proof.");
  const key = await crypto.subtle.importKey(
    "raw", pepperBytes(env), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const mac = await crypto.subtle.sign("HMAC", key, derivedKey);
  return new Uint8Array(mac);
}

function validateSalt(saltText) {
  try {
    const salt = fromBase64Url(String(saltText || ""));
    return salt.length === 16;
  } catch { return false; }
}

function cookieValue(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";
  for (const part of cookieHeader.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    if (part.slice(0, index).trim() === name) return part.slice(index + 1).trim();
  }
  return null;
}

function sessionCookie(token) {
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_TTL_SECONDS}`;
}

function clearSessionCookie() {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
}

function publicUser(row) {
  return {
    userId: row.USER_ID,
    username: row.USERNAME,
    displayName: row.DISPLAY_NAME,
    role: row.ROLE,
    isActive: Boolean(row.IS_ACTIVE),
  };
}

async function issueSession(env, userId) {
  const token = toBase64Url(randomBytes(32));
  const tokenHash = toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(token))));
  const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
  await env.DB.prepare(
    "INSERT INTO Sessions (TOKEN_HASH, USER_ID, EXPIRES_AT) VALUES (?, ?, ?)",
  ).bind(tokenHash, userId, expiresAt).run();
  return { token, tokenHash, expiresAt };
}

export async function getAuthenticatedUser(request, env) {
  const token = cookieValue(request, SESSION_COOKIE);
  if (!token || token.length > 256) return null;
  const tokenHash = toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(token))));
  const row = await env.DB.prepare(`
    SELECT s.TOKEN_HASH, s.USER_ID, s.EXPIRES_AT, s.REVOKED_AT,
           u.USERNAME, u.DISPLAY_NAME, u.ROLE, u.IS_ACTIVE
    FROM Sessions s JOIN Users u ON u.USER_ID = s.USER_ID
    WHERE s.TOKEN_HASH = ? LIMIT 1
  `).bind(tokenHash).first();
  if (!row || row.REVOKED_AT || !row.IS_ACTIVE) return null;
  if (Date.parse(row.EXPIRES_AT) <= Date.now()) {
    await env.DB.prepare("UPDATE Sessions SET REVOKED_AT = ? WHERE TOKEN_HASH = ? AND REVOKED_AT IS NULL")
      .bind(new Date().toISOString(), tokenHash).run();
    return null;
  }
  return { ...publicUser(row), tokenHash };
}

export async function setupStatus(env) {
  const row = await env.DB.prepare("SELECT COUNT(*) AS total FROM Users").first();
  return json({ ok: true, setupRequired: Number(row?.total || 0) === 0 });
}

export async function createLoginChallenge(request, env, url) {
  if (!isSameOriginMutation(request, url)) return json({ ok: false, message: "Request origin is not allowed." }, 403);
  try { pepperBytes(env); }
  catch (error) { console.error("Foodland authentication secret is not configured:", error); return json({ ok: false, message: "Authentication is not configured for this development environment yet." }, 503); }
  let body;
  try { body = await readJson(request, 4_096); }
  catch (error) { return json({ ok: false, message: error.message }, 400); }

  const username = String(body.username || "").trim().toLowerCase();
  if (!validateUsername(username)) return json({ ok: false, message: "Invalid username or password." }, 401);

  const user = await env.DB.prepare(`
    SELECT USER_ID, USERNAME, PASSWORD_SALT, PASSWORD_HASH, IS_ACTIVE,
           FAILED_LOGIN_ATTEMPTS, LOCKED_UNTIL
    FROM Users WHERE USERNAME = ? COLLATE NOCASE LIMIT 1
  `).bind(username).first();
  if (!user || !user.IS_ACTIVE || !parsePasswordVerifier(user.PASSWORD_HASH) || !validateSalt(user.PASSWORD_SALT)) {
    return json({ ok: false, message: "Invalid username or password." }, 401);
  }
  if (user.LOCKED_UNTIL && Date.parse(user.LOCKED_UNTIL) > Date.now()) {
    return json({ ok: false, message: "Too many unsuccessful attempts. Try again after the temporary lockout." }, 429);
  }

  const now = new Date();
  const nowIso = now.toISOString();
  const challengeId = toBase64Url(randomBytes(24));
  const nonce = toBase64Url(randomBytes(32));
  const expiresAt = new Date(now.getTime() + 2 * 60 * 1000).toISOString();
  await env.DB.prepare("DELETE FROM Auth_Challenges WHERE EXPIRES_AT <= ? OR USED_AT IS NOT NULL")
    .bind(nowIso).run();
  await env.DB.prepare(`
    INSERT INTO Auth_Challenges (CHALLENGE_ID, USER_ID, NONCE, EXPIRES_AT)
    VALUES (?, ?, ?, ?)
  `).bind(challengeId, user.USER_ID, nonce, expiresAt).run();

  return json({ ok: true, challengeId, nonce, salt: user.PASSWORD_SALT, iterations: PBKDF2_ITERATIONS });
}

export async function login(request, env, url) {
  if (!isSameOriginMutation(request, url)) return json({ ok: false, message: "Request origin is not allowed." }, 403);
  let body;
  try { body = await readJson(request, 8_192); }
  catch (error) { return json({ ok: false, message: error.message }, 400); }

  const challengeId = String(body.challengeId || "");
  const nonce = String(body.nonce || "");
  const derivedKey = String(body.derivedKey || "");
  if (!/^[A-Za-z0-9_-]{32,64}$/.test(challengeId) || !/^[A-Za-z0-9_-]{40,64}$/.test(nonce) || !/^[A-Za-z0-9_-]{43}$/.test(derivedKey)) {
    return json({ ok: false, message: "Invalid username or password." }, 401);
  }

  const challenge = await env.DB.prepare(`
    SELECT c.CHALLENGE_ID, c.NONCE, c.EXPIRES_AT, c.USED_AT,
           u.USER_ID, u.USERNAME, u.DISPLAY_NAME, u.PASSWORD_HASH,
           u.ROLE, u.IS_ACTIVE, u.FAILED_LOGIN_ATTEMPTS, u.LOCKED_UNTIL
    FROM Auth_Challenges c JOIN Users u ON u.USER_ID = c.USER_ID
    WHERE c.CHALLENGE_ID = ? LIMIT 1
  `).bind(challengeId).first();
  const nowIso = new Date().toISOString();
  if (!challenge || challenge.USED_AT || Date.parse(challenge.EXPIRES_AT) <= Date.now() || !challenge.IS_ACTIVE || !constantTimeEqual(nonce, challenge.NONCE)) {
    return json({ ok: false, message: "Login challenge expired. Please try again." }, 401);
  }
  if (challenge.LOCKED_UNTIL && Date.parse(challenge.LOCKED_UNTIL) > Date.now()) {
    return json({ ok: false, message: "Too many unsuccessful attempts. Try again after the temporary lockout." }, 429);
  }

  const consumed = await env.DB.prepare(`
    UPDATE Auth_Challenges SET USED_AT = ?
    WHERE CHALLENGE_ID = ? AND USED_AT IS NULL AND EXPIRES_AT > ?
  `).bind(nowIso, challengeId, nowIso).run();
  if (Number(consumed.meta?.changes || 0) !== 1) {
    return json({ ok: false, message: "Login challenge expired. Please try again." }, 401);
  }

  let valid = false;
  try {
    const storedVerifier = parsePasswordVerifier(challenge.PASSWORD_HASH);
    const submittedVerifier = await verifierFromClientKey(env, derivedKey);
    valid = Boolean(storedVerifier && constantTimeEqual(storedVerifier, submittedVerifier));
  } catch (error) {
    console.error("Foodland login verification error:", error);
    return json({ ok: false, message: "Authentication service is not configured correctly. Contact the application owner." }, 503);
  }

  if (!valid) {
    const attempts = Number(challenge.FAILED_LOGIN_ATTEMPTS || 0) + 1;
    const lockedUntil = attempts >= MAX_LOGIN_FAILURES
      ? new Date(Date.now() + LOCKOUT_MINUTES * 60 * 1000).toISOString()
      : null;
    await env.DB.prepare(`
      UPDATE Users SET FAILED_LOGIN_ATTEMPTS = ?, LOCKED_UNTIL = ?, UPDATED_AT = CURRENT_TIMESTAMP
      WHERE USER_ID = ?
    `).bind(attempts, lockedUntil, challenge.USER_ID).run();
    return json({ ok: false, message: attempts >= MAX_LOGIN_FAILURES
      ? "Too many unsuccessful attempts. This account is temporarily locked; contact the administrator if you need help."
      : "Invalid username or password." }, attempts >= MAX_LOGIN_FAILURES ? 429 : 401);
  }

  await env.DB.prepare(`
    UPDATE Users SET FAILED_LOGIN_ATTEMPTS = 0, LOCKED_UNTIL = NULL, UPDATED_AT = CURRENT_TIMESTAMP
    WHERE USER_ID = ?
  `).bind(challenge.USER_ID).run();
  const session = await issueSession(env, challenge.USER_ID);
  await env.DB.prepare("DELETE FROM Sessions WHERE EXPIRES_AT <= ? OR REVOKED_AT IS NOT NULL")
    .bind(nowIso).run();
  return json({ ok: true, message: "Login successful.", user: publicUser(challenge) }, 200, {
    "Set-Cookie": sessionCookie(session.token),
  });
}

export async function currentSession(request, env) {
  const user = await getAuthenticatedUser(request, env);
  if (!user) return json({ ok: false, authenticated: false, message: "Not signed in." }, 401);
  const { tokenHash, ...safeUser } = user;
  return json({ ok: true, authenticated: true, user: safeUser });
}

export async function logout(request, env, url) {
  if (!isSameOriginMutation(request, url)) return json({ ok: false, message: "Request origin is not allowed." }, 403);
  const user = await getAuthenticatedUser(request, env);
  if (user?.tokenHash) {
    await env.DB.prepare("UPDATE Sessions SET REVOKED_AT = ? WHERE TOKEN_HASH = ? AND REVOKED_AT IS NULL")
      .bind(new Date().toISOString(), user.tokenHash).run();
  }
  return json({ ok: true, message: "Signed out." }, 200, { "Set-Cookie": clearSessionCookie() });
}

export async function passwordMeta(request, env) {
  const user = await getAuthenticatedUser(request, env);
  if (!user) return json({ ok: false, message: "Please sign in." }, 401);
  const row = await env.DB.prepare("SELECT PASSWORD_SALT FROM Users WHERE USER_ID = ? AND IS_ACTIVE = 1")
    .bind(user.userId).first();
  return json({ ok: true, salt: row?.PASSWORD_SALT || "", iterations: PBKDF2_ITERATIONS });
}

export async function changePassword(request, env, url) {
  if (!isSameOriginMutation(request, url)) return json({ ok: false, message: "Request origin is not allowed." }, 403);
  const user = await getAuthenticatedUser(request, env);
  if (!user) return json({ ok: false, message: "Please sign in again." }, 401);
  let body;
  try { body = await readJson(request, 8_192); }
  catch (error) { return json({ ok: false, message: error.message }, 400); }

  if (!validateSalt(body.newSalt) || !/^[A-Za-z0-9_-]{43}$/.test(String(body.newDerivedKey || ""))) {
    return json({ ok: false, message: "The new password record is invalid." }, 400);
  }
  const row = await env.DB.prepare("SELECT PASSWORD_HASH FROM Users WHERE USER_ID = ? AND IS_ACTIVE = 1")
    .bind(user.userId).first();
  try {
    const currentVerifier = parsePasswordVerifier(row?.PASSWORD_HASH);
    const submittedCurrent = await verifierFromClientKey(env, body.currentDerivedKey);
    if (!currentVerifier || !constantTimeEqual(currentVerifier, submittedCurrent)) {
      return json({ ok: false, message: "Current password is incorrect." }, 401);
    }
    const newVerifier = await verifierFromClientKey(env, body.newDerivedKey);
    const newHash = `pbkdf2-hmac-sha256$${PBKDF2_ITERATIONS}$${toBase64Url(newVerifier)}`;
    await env.DB.prepare(`
      UPDATE Users SET PASSWORD_SALT = ?, PASSWORD_HASH = ?, FAILED_LOGIN_ATTEMPTS = 0,
        LOCKED_UNTIL = NULL, UPDATED_AT = CURRENT_TIMESTAMP WHERE USER_ID = ?
    `).bind(body.newSalt, newHash, user.userId).run();
  } catch (error) {
    console.error("Foodland password change error:", error);
    return json({ ok: false, message: "Password update could not be completed." }, 500);
  }
  await env.DB.prepare(`UPDATE Sessions SET REVOKED_AT = ? WHERE USER_ID = ? AND TOKEN_HASH <> ? AND REVOKED_AT IS NULL`)
    .bind(new Date().toISOString(), user.userId, user.tokenHash).run();
  return json({ ok: true, message: "Password changed. Other sessions have been signed out." });
}

export async function listUsers(request, env) {
  const actor = await getAuthenticatedUser(request, env);
  if (!actor) return json({ ok: false, message: "Please sign in." }, 401);
  if (actor.role !== "MDM_ADMIN") return json({ ok: false, message: "You are not authorised to manage users." }, 403);
  const result = await env.DB.prepare(`
    SELECT USER_ID, USERNAME, DISPLAY_NAME, ROLE, IS_ACTIVE, CREATED_AT, UPDATED_AT
    FROM Users ORDER BY DISPLAY_NAME COLLATE NOCASE
  `).all();
  return json({ ok: true, users: result.results || [] });
}

export async function createUser(request, env, url) {
  if (!isSameOriginMutation(request, url)) return json({ ok: false, message: "Request origin is not allowed." }, 403);
  const actor = await getAuthenticatedUser(request, env);
  if (!actor) return json({ ok: false, message: "Please sign in." }, 401);
  if (actor.role !== "MDM_ADMIN") return json({ ok: false, message: "Only the MDM administrator can create users." }, 403);
  let body;
  try { body = await readJson(request, 8_192); }
  catch (error) { return json({ ok: false, message: error.message }, 400); }

  const username = String(body.username || "").trim().toLowerCase();
  const displayName = String(body.displayName || "").trim();
  const role = String(body.role || "");
  if (!validateUsername(username)) return json({ ok: false, message: "Username must be 3–32 characters and use only letters, numbers, dots, underscores or hyphens." }, 400);
  if (!validateDisplayName(displayName)) return json({ ok: false, message: "Enter a display name between 2 and 80 characters." }, 400);
  if (!new Set(["AUDIT_ADMIN", "AUDITOR"]).has(role)) return json({ ok: false, message: "You can create only Audit Administrator or Auditor accounts." }, 400);
  if (!validateSalt(body.passwordSalt) || !/^[A-Za-z0-9_-]{43}$/.test(String(body.derivedKey || ""))) {
    return json({ ok: false, message: "The password record is invalid." }, 400);
  }
  const existing = await env.DB.prepare("SELECT USER_ID FROM Users WHERE USERNAME = ? COLLATE NOCASE")
    .bind(username).first();
  if (existing) return json({ ok: false, message: "That username is already in use." }, 409);

  const verifier = await verifierFromClientKey(env, body.derivedKey);
  const passwordHash = `pbkdf2-hmac-sha256$${PBKDF2_ITERATIONS}$${toBase64Url(verifier)}`;
  const userId = `USR-${toBase64Url(randomBytes(12))}`;
  try {
    await env.DB.prepare(`
      INSERT INTO Users (USER_ID, USERNAME, DISPLAY_NAME, PASSWORD_SALT, PASSWORD_HASH, ROLE, IS_ACTIVE)
      VALUES (?, ?, ?, ?, ?, ?, 1)
    `).bind(userId, username, displayName, body.passwordSalt, passwordHash, role).run();
  } catch (error) {
    if (String(error?.message || "").toLowerCase().includes("unique")) return json({ ok: false, message: "That username is already in use." }, 409);
    throw error;
  }
  return json({ ok: true, message: "User created.", user: { userId, username, displayName, role, isActive: true } }, 201);
}

export async function setUserActive(request, env, url, userId) {
  if (!isSameOriginMutation(request, url)) return json({ ok: false, message: "Request origin is not allowed." }, 403);
  const actor = await getAuthenticatedUser(request, env);
  if (!actor) return json({ ok: false, message: "Please sign in." }, 401);
  if (actor.role !== "MDM_ADMIN") return json({ ok: false, message: "Only the MDM administrator can manage user access." }, 403);
  if (!userId || userId === actor.userId) return json({ ok: false, message: "You cannot deactivate your own account." }, 400);
  let body;
  try { body = await readJson(request, 4_096); }
  catch (error) { return json({ ok: false, message: error.message }, 400); }
  if (typeof body.isActive !== "boolean") return json({ ok: false, message: "isActive must be true or false." }, 400);
  const target = await env.DB.prepare("SELECT USER_ID, ROLE FROM Users WHERE USER_ID = ?").bind(userId).first();
  if (!target) return json({ ok: false, message: "User not found." }, 404);
  if (target.ROLE === "MDM_ADMIN") return json({ ok: false, message: "The MDM administrator account cannot be changed here." }, 403);
  await env.DB.prepare("UPDATE Users SET IS_ACTIVE = ?, UPDATED_AT = CURRENT_TIMESTAMP WHERE USER_ID = ?")
    .bind(body.isActive ? 1 : 0, userId).run();
  if (!body.isActive) {
    await env.DB.prepare("UPDATE Sessions SET REVOKED_AT = ? WHERE USER_ID = ? AND REVOKED_AT IS NULL")
      .bind(new Date().toISOString(), userId).run();
  }
  return json({ ok: true, message: body.isActive ? "User activated." : "User deactivated." });
}

export function methodNotAllowed(allow) {
  return json({ ok: false, message: "Method not allowed." }, 405, { Allow: allow });
}

export function notFound() {
  return json({ ok: false, message: "API endpoint not found." }, 404);
}
