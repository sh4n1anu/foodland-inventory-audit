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
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

async function sha256Base64Url(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return toBase64Url(new Uint8Array(digest));
}

function constantTimeEqual(a, b) {
  const left = encoder.encode(String(a));
  const right = encoder.encode(String(b));
  const length = Math.max(left.length, right.length);
  let diff = left.length ^ right.length;
  for (let i = 0; i < length; i += 1) {
    diff |= (left[i] || 0) ^ (right[i] || 0);
  }
  return diff === 0;
}

async function derivePasswordHash(password, saltBytes, iterations = PBKDF2_ITERATIONS) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
    key,
    256,
  );
  return toBase64Url(new Uint8Array(bits));
}

async function createPasswordRecord(password) {
  const salt = randomBytes(16);
  const hash = await derivePasswordHash(password, salt);
  return {
    salt: toBase64Url(salt),
    hash: `pbkdf2-sha256$${PBKDF2_ITERATIONS}$${hash}`,
  };
}

async function verifyPassword(password, saltText, storedHash) {
  const parts = String(storedHash || "").split("$");
  if (parts.length !== 3 || parts[0] !== "pbkdf2-sha256") return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 100_000 || iterations > 1_000_000) return false;
  let salt;
  try {
    salt = fromBase64Url(saltText);
  } catch {
    return false;
  }
  const actual = await derivePasswordHash(password, salt, iterations);
  return constantTimeEqual(actual, parts[2]);
}

function cookieValue(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";
  for (const part of cookieHeader.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    const key = part.slice(0, index).trim();
    if (key === name) return part.slice(index + 1).trim();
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

function validateUsername(value) {
  return /^[a-zA-Z0-9._-]{3,32}$/.test(String(value || "").trim());
}

function validatePassword(value) {
  return typeof value === "string" && value.length >= 12 && value.length <= 128;
}

function validateDisplayName(value) {
  const name = String(value || "").trim();
  return name.length >= 2 && name.length <= 80;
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

function isSameOriginPost(request, url) {
  const origin = request.headers.get("Origin");
  const contentType = request.headers.get("Content-Type") || "";
  return origin === url.origin && contentType.toLowerCase().includes("application/json");
}

async function readJson(request, maxBytes = 16_384) {
  const declaredLength = Number(request.headers.get("Content-Length") || 0);
  if (declaredLength > maxBytes) throw new Error("Request is too large.");
  const text = await request.text();
  if (encoder.encode(text).length > maxBytes) throw new Error("Request is too large.");
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("Request body must be valid JSON.");
  }
}

async function issueSession(env, userId) {
  const token = toBase64Url(randomBytes(32));
  const tokenHash = await sha256Base64Url(token);
  const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
  await env.DB.prepare(
    "INSERT INTO Sessions (TOKEN_HASH, USER_ID, EXPIRES_AT) VALUES (?, ?, ?)",
  ).bind(tokenHash, userId, expiresAt).run();
  return { token, tokenHash, expiresAt };
}

export async function getAuthenticatedUser(request, env) {
  const token = cookieValue(request, SESSION_COOKIE);
  if (!token || token.length > 256) return null;
  const tokenHash = await sha256Base64Url(token);
  const row = await env.DB.prepare(`
    SELECT s.TOKEN_HASH, s.USER_ID, s.EXPIRES_AT, s.REVOKED_AT,
           u.USERNAME, u.DISPLAY_NAME, u.ROLE, u.IS_ACTIVE
    FROM Sessions s
    JOIN Users u ON u.USER_ID = s.USER_ID
    WHERE s.TOKEN_HASH = ?
    LIMIT 1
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

export async function bootstrapAdmin(request, env, url) {
  if (!isSameOriginPost(request, url)) return json({ ok: false, message: "Request origin is not allowed." }, 403);
  if (!env.BOOTSTRAP_SECRET || String(env.BOOTSTRAP_SECRET).length < 32) {
    return json({ ok: false, message: "Initial setup is not configured. Ask the application owner to configure the one-time setup secret." }, 503);
  }

  let body;
  try { body = await readJson(request); }
  catch (error) { return json({ ok: false, message: error.message }, 400); }

  const suppliedSecret = String(body.bootstrapSecret || "");
  if (!constantTimeEqual(suppliedSecret, env.BOOTSTRAP_SECRET)) {
    return json({ ok: false, message: "The one-time setup code is incorrect." }, 401);
  }

  const username = String(body.username || "").trim().toLowerCase();
  const displayName = String(body.displayName || "").trim();
  const password = body.password;
  const confirmPassword = body.confirmPassword;

  if (!validateUsername(username)) return json({ ok: false, message: "Username must be 3–32 characters and use only letters, numbers, dots, underscores or hyphens." }, 400);
  if (!validateDisplayName(displayName)) return json({ ok: false, message: "Enter a display name between 2 and 80 characters." }, 400);
  if (!validatePassword(password)) return json({ ok: false, message: "Use a password between 12 and 128 characters." }, 400);
  if (password !== confirmPassword) return json({ ok: false, message: "The passwords do not match." }, 400);

  const existing = await env.DB.prepare("SELECT COUNT(*) AS total FROM Users").first();
  if (Number(existing?.total || 0) !== 0) {
    return json({ ok: false, message: "Initial setup has already been completed. Use the normal login screen." }, 409);
  }

  const passwordRecord = await createPasswordRecord(password);
  const userId = `USR-${toBase64Url(randomBytes(12))}`;
  const insert = await env.DB.prepare(`
    INSERT INTO Users (
      USER_ID, USERNAME, DISPLAY_NAME, PASSWORD_SALT, PASSWORD_HASH, ROLE, IS_ACTIVE
    )
    SELECT ?, ?, ?, ?, ?, 'MDM_ADMIN', 1
    WHERE NOT EXISTS (SELECT 1 FROM Users)
  `).bind(userId, username, displayName, passwordRecord.salt, passwordRecord.hash).run();

  if (Number(insert.meta?.changes || 0) !== 1) {
    return json({ ok: false, message: "Initial setup was already completed by another request. Please sign in." }, 409);
  }

  const session = await issueSession(env, userId);
  return json(
    { ok: true, message: "The first MDM administrator has been created.", user: { userId, username, displayName, role: "MDM_ADMIN", isActive: true } },
    201,
    { "Set-Cookie": sessionCookie(session.token) },
  );
}

export async function login(request, env, url) {
  if (!isSameOriginPost(request, url)) return json({ ok: false, message: "Request origin is not allowed." }, 403);
  let body;
  try { body = await readJson(request, 8_192); }
  catch (error) { return json({ ok: false, message: error.message }, 400); }

  const username = String(body.username || "").trim().toLowerCase();
  const password = body.password;
  if (!validateUsername(username) || typeof password !== "string" || password.length > 128) {
    return json({ ok: false, message: "Invalid username or password." }, 401);
  }

  const user = await env.DB.prepare(`
    SELECT USER_ID, USERNAME, DISPLAY_NAME, PASSWORD_SALT, PASSWORD_HASH,
           ROLE, IS_ACTIVE, FAILED_LOGIN_ATTEMPTS, LOCKED_UNTIL
    FROM Users WHERE USERNAME = ? COLLATE NOCASE LIMIT 1
  `).bind(username).first();

  if (!user || !user.IS_ACTIVE) return json({ ok: false, message: "Invalid username or password." }, 401);
  if (user.LOCKED_UNTIL && Date.parse(user.LOCKED_UNTIL) > Date.now()) {
    return json({ ok: false, message: "Too many unsuccessful attempts. Try again after the temporary lockout." }, 429);
  }

  const valid = await verifyPassword(password, user.PASSWORD_SALT, user.PASSWORD_HASH);
  if (!valid) {
    const attempts = Number(user.FAILED_LOGIN_ATTEMPTS || 0) + 1;
    const lockedUntil = attempts >= MAX_LOGIN_FAILURES
      ? new Date(Date.now() + LOCKOUT_MINUTES * 60 * 1000).toISOString()
      : user.LOCKED_UNTIL;
    await env.DB.prepare(`
      UPDATE Users
      SET FAILED_LOGIN_ATTEMPTS = ?, LOCKED_UNTIL = ?, UPDATED_AT = CURRENT_TIMESTAMP
      WHERE USER_ID = ?
    `).bind(attempts, lockedUntil, user.USER_ID).run();
    return json({ ok: false, message: attempts >= MAX_LOGIN_FAILURES
      ? "Too many unsuccessful attempts. This account is temporarily locked; contact the administrator if you need help."
      : "Invalid username or password." }, attempts >= MAX_LOGIN_FAILURES ? 429 : 401);
  }

  await env.DB.prepare(`
    UPDATE Users
    SET FAILED_LOGIN_ATTEMPTS = 0, LOCKED_UNTIL = NULL, UPDATED_AT = CURRENT_TIMESTAMP
    WHERE USER_ID = ?
  `).bind(user.USER_ID).run();

  const session = await issueSession(env, user.USER_ID);
  await env.DB.prepare("DELETE FROM Sessions WHERE EXPIRES_AT <= ? OR REVOKED_AT IS NOT NULL")
    .bind(new Date().toISOString()).run();

  return json({ ok: true, message: "Login successful.", user: publicUser(user) }, 200, {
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
  if (!isSameOriginPost(request, url)) return json({ ok: false, message: "Request origin is not allowed." }, 403);
  const user = await getAuthenticatedUser(request, env);
  if (user?.tokenHash) {
    await env.DB.prepare("UPDATE Sessions SET REVOKED_AT = ? WHERE TOKEN_HASH = ? AND REVOKED_AT IS NULL")
      .bind(new Date().toISOString(), user.tokenHash).run();
  }
  return json({ ok: true, message: "Signed out." }, 200, { "Set-Cookie": clearSessionCookie() });
}

export async function changePassword(request, env, url) {
  if (!isSameOriginPost(request, url)) return json({ ok: false, message: "Request origin is not allowed." }, 403);
  const user = await getAuthenticatedUser(request, env);
  if (!user) return json({ ok: false, message: "Please sign in again." }, 401);

  let body;
  try { body = await readJson(request, 8_192); }
  catch (error) { return json({ ok: false, message: error.message }, 400); }
  if (typeof body.currentPassword !== "string" || !validatePassword(body.newPassword)) {
    return json({ ok: false, message: "Enter your current password and a new password of at least 12 characters." }, 400);
  }
  if (body.newPassword !== body.confirmPassword) return json({ ok: false, message: "The new passwords do not match." }, 400);

  const row = await env.DB.prepare("SELECT PASSWORD_SALT, PASSWORD_HASH FROM Users WHERE USER_ID = ? AND IS_ACTIVE = 1")
    .bind(user.userId).first();
  if (!row || !(await verifyPassword(body.currentPassword, row.PASSWORD_SALT, row.PASSWORD_HASH))) {
    return json({ ok: false, message: "Current password is incorrect." }, 401);
  }

  const passwordRecord = await createPasswordRecord(body.newPassword);
  await env.DB.prepare(`
    UPDATE Users SET PASSWORD_SALT = ?, PASSWORD_HASH = ?, FAILED_LOGIN_ATTEMPTS = 0,
      LOCKED_UNTIL = NULL, UPDATED_AT = CURRENT_TIMESTAMP WHERE USER_ID = ?
  `).bind(passwordRecord.salt, passwordRecord.hash, user.userId).run();

  // Revoke other sessions, but keep the session used for this password change.
  await env.DB.prepare(`
    UPDATE Sessions SET REVOKED_AT = ?
    WHERE USER_ID = ? AND TOKEN_HASH <> ? AND REVOKED_AT IS NULL
  `).bind(new Date().toISOString(), user.userId, user.tokenHash).run();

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
  if (!isSameOriginPost(request, url)) return json({ ok: false, message: "Request origin is not allowed." }, 403);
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
  if (!validatePassword(body.password)) return json({ ok: false, message: "Use a password between 12 and 128 characters." }, 400);
  if (!new Set(["AUDIT_ADMIN", "AUDITOR"]).has(role)) return json({ ok: false, message: "You can create only Audit Administrator or Auditor accounts." }, 400);

  const existing = await env.DB.prepare("SELECT USER_ID FROM Users WHERE USERNAME = ? COLLATE NOCASE")
    .bind(username).first();
  if (existing) return json({ ok: false, message: "That username is already in use." }, 409);

  const passwordRecord = await createPasswordRecord(body.password);
  const userId = `USR-${toBase64Url(randomBytes(12))}`;
  try {
    await env.DB.prepare(`
      INSERT INTO Users (USER_ID, USERNAME, DISPLAY_NAME, PASSWORD_SALT, PASSWORD_HASH, ROLE, IS_ACTIVE)
      VALUES (?, ?, ?, ?, ?, ?, 1)
    `).bind(userId, username, displayName, passwordRecord.salt, passwordRecord.hash, role).run();
  } catch (error) {
    if (String(error?.message || "").toLowerCase().includes("unique")) {
      return json({ ok: false, message: "That username is already in use." }, 409);
    }
    throw error;
  }
  return json({ ok: true, message: "User created.", user: { userId, username, displayName, role, isActive: true } }, 201);
}

export async function setUserActive(request, env, url, userId) {
  if (!isSameOriginPost(request, url)) return json({ ok: false, message: "Request origin is not allowed." }, 403);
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
