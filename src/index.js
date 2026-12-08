const ITERATIONS = 100000;
const SESSION_DAYS = 7;

const json = (data, status = 200, extra = {}) =>
  Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      ...extra
    }
  });

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function sha256(value) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );
  return base64url(new Uint8Array(hash));
}

async function hashPassword(password, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: ITERATIONS,
      hash: "SHA-256"
    },
    key,
    256
  );

  return `pbkdf2$${ITERATIONS}$${base64url(salt)}$${base64url(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  try {
    const [algorithm, iterations, saltText, expected] = stored.split("$");
    if (algorithm !== "pbkdf2" || Number(iterations) !== ITERATIONS) return false;

    const result = await hashPassword(
      password,
      fromBase64url(saltText)
    );

    const actual = result.split("$")[3];
    if (actual.length !== expected.length) return false;

    let difference = 0;
    for (let i = 0; i < actual.length; i++) {
      difference |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
    }
    return difference === 0;
  } catch {
    return false;
  }
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  const item = cookies.split(";").map(v => v.trim())
    .find(v => v.startsWith(name + "="));
  return item ? item.substring(name.length + 1) : null;
}

function sessionCookie(token) {
  return `__Host-session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_DAYS * 86400}`;
}

function clearSessionCookie() {
  return "__Host-session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0";
}

function validOrigin(request) {
  const origin = request.headers.get("Origin");
  return !origin || origin === new URL(request.url).origin;
}

async function readBody(request) {
  const length = Number(request.headers.get("Content-Length") || 0);
  if (length > 10000) throw new Error("Request too large");
  return await request.json();
}

async function createSession(userId, env) {
  const token = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await sha256(token);
  const sessionId = crypto.randomUUID();
  const expiresAt = new Date(
    Date.now() + SESSION_DAYS * 86400000
  ).toISOString();

  await env.DB.prepare(
    `INSERT INTO sessions (id, user_id, token_hash, expires_at)
     VALUES (?, ?, ?, ?)`
  ).bind(sessionId, userId, tokenHash, expiresAt).run();

  return token;
}

async function getCurrentUser(request, env) {
  const token = getCookie(request, "__Host-session");
  if (!token) return null;

  const tokenHash = await sha256(token);

  const result = await env.DB.prepare(
    `SELECT users.id, users.name, users.email, users.role
     FROM sessions
     JOIN users ON users.id = sessions.user_id
     WHERE sessions.token_hash = ?
       AND sessions.expires_at > ?`
  ).bind(tokenHash, new Date().toISOString()).first();

  return result || null;
}

async function register(request, env) {
  if (!validOrigin(request)) return json({ success: false, message: "Invalid request origin." }, 403);

  let body;
  try {
    body = await readBody(request);
  } catch {
    return json({ success: false, message: "Invalid request body." }, 400);
  }

  const name = String(body.name || "").trim();
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");

  if (name.length < 2 || name.length > 80) {
    return json({ success: false, message: "Enter a name between 2 and 80 characters." }, 400);
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return json({ success: false, message: "Enter a valid email address." }, 400);
  }

  if (password.length < 12 || password.length > 128) {
    return json({ success: false, message: "Password must contain 12–128 characters." }, 400);
  }

  const existing = await env.DB.prepare(
    "SELECT id FROM users WHERE email = ?"
  ).bind(email).first();

  if (existing) {
    return json({ success: false, message: "An account with this email already exists." }, 409);
  }

  const userId = crypto.randomUUID();
  const passwordHash = await hashPassword(password);

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO users (id, name, email, password_hash, role)
       VALUES (?, ?, ?, ?, 'customer')`
    ).bind(userId, name, email, passwordHash),

    env.DB.prepare(
      `INSERT INTO subscriptions (id, user_id, plan, status)
       VALUES (?, ?, 'free', 'active')`
    ).bind(crypto.randomUUID(), userId)
  ]);

  const token = await createSession(userId, env);

  return json({
    success: true,
    message: "Account created successfully.",
    user: { id: userId, name, email, role: "customer" }
  }, 201, { "Set-Cookie": sessionCookie(token) });
}

async function login(request, env) {
  if (!validOrigin(request)) return json({ success: false, message: "Invalid request origin." }, 403);

  let body;
  try {
    body = await readBody(request);
  } catch {
    return json({ success: false, message: "Invalid request body." }, 400);
  }

  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");

  if (!email || !password || password.length > 128) {
    return json({ success: false, message: "Invalid email or password." }, 400);
  }

  const user = await env.DB.prepare(
    "SELECT id, name, email, password_hash, role FROM users WHERE email = ?"
  ).bind(email).first();

  if (!user || !(await verifyPassword(password, user.password_hash))) {
    return json({ success: false, message: "Invalid email or password." }, 401);
  }

  const token = await createSession(user.id, env);

  return json({
    success: true,
    message: "Login successful.",
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role
    }
  }, 200, { "Set-Cookie": sessionCookie(token) });
}

async function logout(request, env) {
  if (!validOrigin(request)) return json({ success: false, message: "Invalid request origin." }, 403);

  const token = getCookie(request, "__Host-session");

  if (token) {
    await env.DB.prepare(
      "DELETE FROM sessions WHERE token_hash = ?"
    ).bind(await sha256(token)).run();
  }

  return json(
    { success: true, message: "Logged out successfully." },
    200,
    { "Set-Cookie": clearSessionCookie() }
  );
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    try {
      if (path === "/api/health" && request.method === "GET") {
        return json({
          success: true,
          platform: "AutoPilot AI",
          status: "operational",
          database: env.DB ? "configured" : "missing"
        });
      }

      if (!env.DB && path.startsWith("/api/")) {
        return json({ success: false, message: "Database is not configured." }, 503);
      }

      if (path === "/api/auth/register" && request.method === "POST") {
        return await register(request, env);
      }

      if (path === "/api/auth/login" && request.method === "POST") {
        return await login(request, env);
      }

      if (path === "/api/auth/logout" && request.method === "POST") {
        return await logout(request, env);
      }

      if (path === "/api/auth/me" && request.method === "GET") {
        const user = await getCurrentUser(request, env);
        if (!user) {
          return json({ success: false, message: "Not authenticated." }, 401);
        }
        return json({ success: true, user });
      }

      if (path.startsWith("/api/")) {
        return json({ success: false, message: "API endpoint not found." }, 404);
      }

      if (env.ASSETS) return env.ASSETS.fetch(request);

      return new Response("AutoPilot AI is running.", {
        headers: { "Content-Type": "text/plain" }
      });
    } catch (error) {
      console.error("Worker error:", error);
      return json({ success: false, message: "An internal server error occurred." }, 500);
    }
  }
};
