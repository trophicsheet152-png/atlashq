const encoder = new TextEncoder();
const decoder = new TextDecoder();
const COOKIE_NAME = "__Host-atlas_admin";
const SESSION_SECONDS = 12 * 60 * 60;
const MAX_LOGIN_BODY = 2048;

function base64UrlEncode(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function base64UrlDecode(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Invalid token");
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function constantTimeEqual(left, right) {
  if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array) || left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index];
  return difference === 0;
}

function secureHeaders(headers, privateResponse = false) {
  const output = new Headers(headers);
  output.set("X-Content-Type-Options", "nosniff");
  output.set("X-Frame-Options", "DENY");
  output.set("Referrer-Policy", "no-referrer");
  output.set("Strict-Transport-Security", "max-age=31536000");
  output.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
  output.set("Cross-Origin-Opener-Policy", "same-origin");
  output.set("Content-Security-Policy", "default-src 'self'; base-uri 'self'; object-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' https://images.pexels.com; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests");
  if (privateResponse) {
    output.set("Cache-Control", "no-store, max-age=0");
    output.set("Pragma", "no-cache");
    output.set("X-Robots-Tag", "noindex, nofollow, noarchive");
  }
  return output;
}

function withSecurity(response, privateResponse = false) {
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: secureHeaders(response.headers, privateResponse)
  });
}

function jsonResponse(data, status = 200, extraHeaders = {}, privateResponse = true) {
  const headers = new Headers(extraHeaders);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store, max-age=0");
  return withSecurity(new Response(JSON.stringify(data), { status, headers }), privateResponse);
}

function textResponse(message, status = 400, privateResponse = true) {
  return withSecurity(new Response(message, {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }
  }), privateResponse);
}

function redirectResponse(location) {
  return withSecurity(new Response(null, {
    status: 302,
    headers: { Location: location, "Cache-Control": "no-store" }
  }), true);
}

function isSameOrigin(request) {
  const url = new URL(request.url);
  return request.headers.get("Origin") === url.origin;
}

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";
  for (const entry of cookieHeader.split(";")) {
    const separator = entry.indexOf("=");
    if (separator < 0) continue;
    if (entry.slice(0, separator).trim() === name) return entry.slice(separator + 1).trim();
  }
  return null;
}

async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function createSessionToken(secret) {
  const now = Math.floor(Date.now() / 1000);
  const nonce = new Uint8Array(16);
  crypto.getRandomValues(nonce);
  const payload = base64UrlEncode(encoder.encode(JSON.stringify({
    role: "owner",
    sid: base64UrlEncode(nonce),
    iat: now,
    exp: now + SESSION_SECONDS
  })));
  const key = await importHmacKey(secret);
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(payload));
  return payload + "." + base64UrlEncode(new Uint8Array(signature));
}

async function hasOwnerSession(request, env) {
  try {
    const secret = env.SESSION_SECRET;
    const token = getCookie(request, COOKIE_NAME);
    if (typeof secret !== "string" || secret.length < 32 || !token) return false;
    const parts = token.split(".");
    if (parts.length !== 2) return false;
    const key = await importHmacKey(secret);
    const validSignature = await crypto.subtle.verify(
      "HMAC",
      key,
      base64UrlDecode(parts[1]),
      encoder.encode(parts[0])
    );
    if (!validSignature) return false;
    const payload = JSON.parse(decoder.decode(base64UrlDecode(parts[0])));
    const now = Math.floor(Date.now() / 1000);
    return payload.role === "owner" && /^[A-Za-z0-9_-]{22}$/.test(payload.sid) &&
      Number.isInteger(payload.exp) && payload.exp > now &&
      Number.isInteger(payload.iat) && payload.iat <= now + 60;
  } catch {
    return false;
  }
}

function decodeStandardBase64(value) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) throw new Error("Invalid hash");
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

async function verifyOwnerPassword(password, storedHash) {
  try {
    if (typeof password !== "string" || password.length < 1 || password.length > 128) return false;
    if (typeof storedHash !== "string" || storedHash.length > 300) return false;
    const parts = storedHash.split("$");
    if (parts.length !== 4 || parts[0] !== "PBKDF2") return false;
    const iterations = Number(parts[1]);
    if (!Number.isInteger(iterations) || iterations < 200000 || iterations > 1000000) return false;
    const salt = decodeStandardBase64(parts[2]);
    const expected = decodeStandardBase64(parts[3]);
    if (salt.length < 16 || expected.length !== 32) return false;
    const material = await crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );
    const derived = new Uint8Array(await crypto.subtle.deriveBits({
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    }, material, 256));
    return constantTimeEqual(derived, expected);
  } catch {
    return false;
  }
}

async function readBodyLimited(request, limit) {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        await reader.cancel();
        throw new Error("Body too large");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const joined = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return decoder.decode(joined);
}

async function passRateLimit(binding, key) {
  if (!binding || typeof binding.limit !== "function") return false;
  try {
    const result = await binding.limit({ key });
    return result.success === true;
  } catch {
    return false;
  }
}

function sessionCookie(value) {
  return COOKIE_NAME + "=" + value + "; Max-Age=" + SESSION_SECONDS + "; Path=/; Secure; HttpOnly; SameSite=Strict";
}

function expiredCookie() {
  return COOKIE_NAME + "=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict";
}

async function handleApi(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/api/admin/login") {
    if (request.method !== "POST") return jsonResponse({ error: "Method not allowed" }, 405, { Allow: "POST" });
    if (!isSameOrigin(request)) return jsonResponse({ error: "Forbidden" }, 403);
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    if (!await passRateLimit(env.LOGIN_LIMITER, "login:" + ip)) {
      return jsonResponse({ error: "Too many attempts. Try again later." }, 429, { "Retry-After": "60" });
    }
    if (!env.ADMIN_PASSWORD_HASH || !env.SESSION_SECRET || env.SESSION_SECRET.length < 32) {
      return jsonResponse({ error: "Owner login is not configured yet." }, 503);
    }
    const contentType = request.headers.get("Content-Type") || "";
    if (!contentType.toLowerCase().startsWith("application/json")) {
      return jsonResponse({ error: "Unsupported content type" }, 415);
    }
    let body;
    try {
      body = JSON.parse(await readBodyLimited(request, MAX_LOGIN_BODY));
    } catch {
      return jsonResponse({ error: "Invalid request" }, 400);
    }
    if (!body || typeof body.password !== "string" || body.password.length > 128) {
      return jsonResponse({ error: "Invalid sign-in details" }, 400);
    }
    const passwordMatches = await verifyOwnerPassword(body.password, env.ADMIN_PASSWORD_HASH);
    if (!passwordMatches) return jsonResponse({ error: "Sign-in failed" }, 401);
    const token = await createSessionToken(env.SESSION_SECRET);
    return jsonResponse({ ok: true }, 200, { "Set-Cookie": sessionCookie(token) });
  }

  if (path === "/api/admin/logout") {
    if (request.method !== "POST") return jsonResponse({ error: "Method not allowed" }, 405, { Allow: "POST" });
    if (!isSameOrigin(request)) return jsonResponse({ error: "Forbidden" }, 403);
    return jsonResponse({ ok: true }, 200, { "Set-Cookie": expiredCookie() });
  }

  if (path !== "/api/admin/session" && path !== "/api/admin/dashboard") {
    return jsonResponse({ error: "Not found" }, 404);
  }
  if (request.method !== "GET") return jsonResponse({ error: "Method not allowed" }, 405, { Allow: "GET" });
  if (!await hasOwnerSession(request, env)) return jsonResponse({ error: "Unauthorized" }, 401);

  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  if (!await passRateLimit(env.ADMIN_LIMITER, "admin:" + ip)) {
    return jsonResponse({ error: "Rate limit exceeded" }, 429, { "Retry-After": "60" });
  }

  if (path === "/api/admin/session") return jsonResponse({ ok: true, role: "owner" });
  return jsonResponse({
    storefront: "pre-launch",
    checkoutEnabled: false,
    publicFormsEnabled: false,
    paymentsConnected: false,
    customerDatabaseConnected: false,
    adminPasswordHashConfigured: Boolean(env.ADMIN_PASSWORD_HASH),
    sessionSecretConfigured: Boolean(env.SESSION_SECRET),
    rateLimitBindingsConfigured: Boolean(env.LOGIN_LIMITER && env.ADMIN_LIMITER),
    cors: "same-origin only"
  });
}

async function serveAsset(request, env, assetPath = null, privateResponse = false) {
  if (!env.ASSETS || typeof env.ASSETS.fetch !== "function") {
    return textResponse("Site assets are not configured.", 503, privateResponse);
  }
  const url = new URL(request.url);
  const destination = assetPath ? new URL(assetPath, url.origin) : url;
  const assetRequest = new Request(destination.toString(), {
    method: request.method,
    headers: request.headers
  });
  const response = await env.ASSETS.fetch(assetRequest);
  return withSecurity(response, privateResponse);
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const path = url.pathname;

      if (path.startsWith("/api/")) return await handleApi(request, env);

      if (path === "/admin/login" || path === "/admin/login/") {
        if (request.method !== "GET" && request.method !== "HEAD") return textResponse("Method not allowed", 405, true);
        return await serveAsset(request, env, "/admin/login.html", true);
      }

      if (path === "/admin/login.html") {
        if (request.method !== "GET" && request.method !== "HEAD") return textResponse("Method not allowed", 405, true);
        return await serveAsset(request, env, null, true);
      }

      if (path === "/admin-login.js") {
        if (request.method !== "GET" && request.method !== "HEAD") return textResponse("Method not allowed", 405, true);
        return await serveAsset(request, env);
      }

      if (path === "/admin" || path === "/admin/" || path.startsWith("/admin/")) {
        if (request.method !== "GET" && request.method !== "HEAD") return textResponse("Method not allowed", 405, true);
        if (!await hasOwnerSession(request, env)) {
          return redirectResponse(new URL("/admin/login", url.origin).toString());
        }
        if (path === "/admin" || path === "/admin/") {
          return await serveAsset(request, env, "/admin/index.html", true);
        }
        if (path === "/admin/index.html" || path === "/admin/admin.js") {
          return await serveAsset(request, env, null, true);
        }
        return textResponse("Not found", 404, true);
      }

      return await serveAsset(request, env);
    } catch {
      return textResponse("Something went wrong.", 500, false);
    }
  }
};