interface Env {
  DB: D1Database;
  GITHUB_CLIENT_ID: string;
  GITHUB_CLIENT_SECRET: string;
  ADMIN_GITHUB_ID: string;
  SESSION_SECRET: string;
}

interface GitHubUser {
  id: number;
  login: string;
}

interface AdminSession {
  session_hash: string;
  github_user_id: string;
  github_login: string;
  csrf_hash: string;
  expires_at: number;
}

const SESSION_SECONDS = 3600;
const OAUTH_STATE_SECONDS = 600;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

// ==================================================
// GENERAL HELPERS
// ==================================================

function now(): number {
  return Math.floor(Date.now() / 1000);
}

function randomToken(bytes = 32): string {
  const data = crypto.getRandomValues(
    new Uint8Array(bytes)
  );

  return base64url(data);
}

function base64url(bytes: Uint8Array): string {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function decodeBase64url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("Invalid encoding");
  }

  const normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded = normalized.padEnd(
    Math.ceil(normalized.length / 4) * 4,
    "="
  );

  const binary = atob(padded);

  return Uint8Array.from(
    binary,
    char => char.charCodeAt(0)
  );
}

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(value)
  );

  return base64url(new Uint8Array(digest));
}

function escapeHtml(value: string): string {
  const replacements: Record<string, string> = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  };

  return value.replace(
    /[&<>"']/g,
    char => replacements[char]
  );
}

function html(content: string, status = 200): Response {
  return new Response(content, {
    status,
    headers: {
      "Content-Type": "text/html; charset=UTF-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy":
        "default-src 'none'; " +
        "style-src 'unsafe-inline'; " +
        "base-uri 'none'; " +
        "form-action 'self'; " +
        "frame-ancestors 'none'"
    }
  });
}

function json(data: unknown, status = 200): Response {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

function redirect(location: string): Response {
  return new Response(null, {
    status: 303,
    headers: {
      Location: location,
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer"
    }
  });
}

// ==================================================
// COOKIES
// ==================================================

function getCookie(
  request: Request,
  name: string
): string | null {
  const header = request.headers.get("Cookie") || "";

  for (const cookie of header.split(";")) {
    const [key, ...value] = cookie.trim().split("=");

    if (key === name) {
      return value.join("=");
    }
  }

  return null;
}

function cookie(
  name: string,
  value: string,
  maxAge: number,
  sameSite: "Lax" | "Strict" = "Lax"
): string {
  return (
    `${name}=${value}; ` +
    `Path=/; HttpOnly; Secure; ` +
    `SameSite=${sameSite}; Max-Age=${maxAge}`
  );
}

function clearCookie(
  response: Response,
  name: string
): void {
  response.headers.append(
    "Set-Cookie",
    cookie(name, "", 0)
  );
}

// ==================================================
// OAUTH STATE SIGNING
// ==================================================

async function signingKey(
  secret: string
): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    {
      name: "HMAC",
      hash: "SHA-256"
    },
    false,
    ["sign", "verify"]
  );
}

async function signState(
  payload: object,
  secret: string
): Promise<string> {
  const data = base64url(
    encoder.encode(JSON.stringify(payload))
  );

  const key = await signingKey(secret);

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(data)
  );

  return (
    `${data}.` +
    base64url(new Uint8Array(signature))
  );
}

async function verifyState(
  token: string | null,
  secret: string
): Promise<Record<string, unknown> | null> {
  if (!token || token.length > 4096) {
    return null;
  }

  try {
    const parts = token.split(".");

    if (parts.length !== 2) {
      return null;
    }

    const [data, signature] = parts;

    const key = await signingKey(secret);

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      decodeBase64url(signature),
      encoder.encode(data)
    );

    if (!valid) {
      return null;
    }

    const payload = JSON.parse(
      decoder.decode(decodeBase64url(data))
    );

    if (
      !payload ||
      typeof payload !== "object" ||
      typeof payload.exp !== "number" ||
      payload.exp <= now()
    ) {
      return null;
    }

    return payload;
  } catch {
    return null;
  }
}

// ==================================================
// AUTH CONFIGURATION
// ==================================================

function authConfigured(env: Env): boolean {
  return Boolean(
    env.GITHUB_CLIENT_ID &&
    env.GITHUB_CLIENT_SECRET &&
    env.ADMIN_GITHUB_ID &&
    env.SESSION_SECRET &&
    env.SESSION_SECRET.length >= 32
  );
}

// ==================================================
// DATABASE-BACKED ADMIN SESSIONS
// ==================================================

async function createAdminSession(
  env: Env,
  user: GitHubUser
): Promise<{
  sessionToken: string;
  csrfToken: string;
}> {
  const sessionToken = randomToken(48);
  const csrfToken = randomToken(32);

  const sessionHash = await sha256(sessionToken);
  const csrfHash = await sha256(csrfToken);

  await env.DB.prepare(
    `
    INSERT INTO admin_sessions (
      session_hash,
      github_user_id,
      github_login,
      csrf_hash,
      expires_at
    )
    VALUES (?, ?, ?, ?, ?)
    `
  )
    .bind(
      sessionHash,
      String(user.id),
      user.login,
      csrfHash,
      now() + SESSION_SECONDS
    )
    .run();

  return {
    sessionToken,
    csrfToken
  };
}

async function getAdminSession(
  request: Request,
  env: Env
): Promise<AdminSession | null> {
  const token = getCookie(
    request,
    "puks_admin_session"
  );

  if (!token || !authConfigured(env)) {
    return null;
  }

  if (!/^[A-Za-z0-9_-]{64}$/.test(token)) {
    return null;
  }

  const sessionHash = await sha256(token);

  const session = await env.DB.prepare(
    `
    SELECT
      session_hash,
      github_user_id,
      github_login,
      csrf_hash,
      expires_at
    FROM admin_sessions
    WHERE session_hash = ?
      AND expires_at > ?
    LIMIT 1
    `
  )
    .bind(sessionHash, now())
    .first<AdminSession>();

  if (!session) {
    return null;
  }

  if (
    session.github_user_id !==
    env.ADMIN_GITHUB_ID.trim()
  ) {
    return null;
  }

  return session;
}

async function revokeAdminSession(
  request: Request,
  env: Env
): Promise<void> {
  const token = getCookie(
    request,
    "puks_admin_session"
  );

  if (!token) {
    return;
  }

  const sessionHash = await sha256(token);

  await env.DB.prepare(
    "DELETE FROM admin_sessions WHERE session_hash = ?"
  )
    .bind(sessionHash)
    .run();
}

// ==================================================
// PAGE DESIGN
// ==================================================

const styles = `
  :root {
    --primary: #6366f1;
    --secondary: #9333ea;
    --background: #f5f3ff;
    --text: #1e1b4b;
  }

  * {
    box-sizing: border-box;
  }

  body {
    margin: 0;
    min-height: 100vh;
    font-family: system-ui, sans-serif;
    background: var(--background);
    color: var(--text);
  }

  .center {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
  }

  .card {
    background: white;
    border-radius: 22px;
    padding: 40px;
    width: 100%;
    max-width: 480px;
    text-align: center;
    box-shadow: 0 20px 60px rgba(76, 29, 149, .12);
  }

  .logo {
    font-size: 46px;
  }

  h1 {
    margin: 15px 0;
  }

  p {
    color: #64748b;
    line-height: 1.7;
  }

  .button {
    display: inline-block;
    border: 0;
    padding: 14px 24px;
    border-radius: 12px;
    background: linear-gradient(
      135deg,
      var(--primary),
      var(--secondary)
    );
    color: white;
    font-weight: 600;
    text-decoration: none;
    cursor: pointer;
  }

  .button:hover {
    filter: brightness(1.08);
  }

  .button:focus-visible,
  a:focus-visible {
    outline: 3px solid #a5b4fc;
    outline-offset: 3px;
  }

  .header {
    background: linear-gradient(
      135deg,
      #4338ca,
      #7c3aed
    );
    color: white;
    padding: 28px;
  }

  .container {
    max-width: 1100px;
    margin: 35px auto;
    padding: 20px;
  }

  .panel {
    background: white;
    border-radius: 18px;
    padding: 30px;
    box-shadow: 0 10px 35px rgba(76, 29, 149, .08);
  }

  .badge {
    display: inline-block;
    background: #dcfce7;
    color: #166534;
    padding: 8px 14px;
    border-radius: 20px;
    font-size: 13px;
    font-weight: 600;
  }

  @media (max-width: 480px) {
    .card {
      padding: 28px 20px;
    }
  }
`;

function layout(title: string, body: string): string {
  return `
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8">
      <meta
        name="viewport"
        content="width=device-width, initial-scale=1"
      >
      <title>${escapeHtml(title)}</title>
      <style>${styles}</style>
    </head>
    <body>
      ${body}
    </body>
    </html>
  `;
}

// ==================================================
// PAGES
// ==================================================

function homePage(): Response {
  return html(
    layout(
      "PUKS Cloudflare DDNS",
      `
      <main class="center">
        <section class="card">
          <div class="logo">🌐</div>
          <h1>PUKS Cloudflare DDNS</h1>

          <p>
            Secure, open-source Dynamic DNS
            powered by Cloudflare Workers.
          </p>

          <p>
            Registration requires administrator approval.
          </p>

          <a class="button" href="/admin">
            Administrator Portal
          </a>

          <p>
            DDNS services are currently under development.
          </p>
        </section>
      </main>
      `
    )
  );
}

function loginPage(
  message = ""
): Response {
  return html(
    layout(
      "PUKS Administrator Login",
      `
      <main class="center">
        <section class="card">
          <div class="logo">🔐</div>

          <h1>Administrator Login</h1>

          ${
            message
              ? `<p>${escapeHtml(message)}</p>`
              : ""
          }

          <p>
            Sign in using your authorized GitHub account.
          </p>

          <a class="button" href="/auth/github">
            Sign in with GitHub
          </a>

          <p>
            Authorized administrators only.
          </p>
        </section>
      </main>
      `
    )
  );
}

function dashboardPage(
  session: AdminSession,
  csrfToken: string
): Response {
  const username = escapeHtml(
    session.github_login
  );

  return html(
    layout(
      "PUKS DDNS Admin",
      `
      <header class="header">
        <h1>🌐 PUKS Cloudflare DDNS</h1>
        <div>Administrator Control Panel</div>
      </header>

      <main class="container">
        <section class="panel">
          <span class="badge">
            ● Authenticated Administrator
          </span>

          <h2>Welcome, ${username}! 👋</h2>

          <p>
            Your GitHub administrator authentication
            is working.
          </p>

          <p>
            Your administrator session is stored securely
            in Cloudflare D1.
          </p>

          <p>
            User approvals, DNS management,
            statistics and audit logs are coming next.
          </p>

          <form method="POST" action="/auth/logout">
            <input
              type="hidden"
              name="csrf"
              value="${escapeHtml(csrfToken)}"
            >

            <button class="button" type="submit">
              Sign out
            </button>
          </form>
        </section>
      </main>
      `
    )
  );
}

// ==================================================
// MAIN WORKER
// ==================================================

export default {
  async fetch(
    request: Request,
    env: Env
  ): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    // ----------------------------------------------
    // HEALTH
    // ----------------------------------------------

    if (
      path === "/api/health" &&
      request.method === "GET"
    ) {
      return json({
        success: true,
        service: "PUKS Cloudflare DDNS",
        status: "running"
      });
    }

    // ----------------------------------------------
    // DATABASE HEALTH
    // ----------------------------------------------

    if (
      path === "/api/db-health" &&
      request.method === "GET"
    ) {
      try {
        const result = await env.DB
          .prepare("SELECT 1 AS connected")
          .first<{ connected: number }>();

        return json({
          success: result?.connected === 1,
          database: "puks-ddns-db",
          status:
            result?.connected === 1
              ? "connected"
              : "error"
        });
      } catch {
        return json(
          {
            success: false,
            status: "database unavailable"
          },
          503
        );
      }
    }

    // ----------------------------------------------
    // HOMEPAGE
    // ----------------------------------------------

    if (
      path === "/" &&
      request.method === "GET"
    ) {
      return homePage();
    }

    // ----------------------------------------------
    // ADMIN DASHBOARD OR LOGIN PAGE
    // ----------------------------------------------

    if (
      path === "/admin" &&
      request.method === "GET"
    ) {
      if (!authConfigured(env)) {
        return new Response(
          "Authentication is not configured",
          { status: 503 }
        );
      }

      const session = await getAdminSession(
        request,
        env
      );

      if (!session) {
        return loginPage();
      }

      // CSRF token is generated for the page and
      // stored in the session database record.
      // For the initial implementation, use a
      // short-lived signed form token instead.
      const csrfToken = await signState(
        {
          purpose: "logout",
          sid: session.session_hash,
          exp: now() + 600
        },
        env.SESSION_SECRET
      );

      return dashboardPage(session, csrfToken);
    }

    // ----------------------------------------------
    // START GITHUB LOGIN
    // ----------------------------------------------

    if (
      path === "/auth/github" &&
      request.method === "GET"
    ) {
      if (!authConfigured(env)) {
        return new Response(
          "Authentication is not configured",
          { status: 503 }
        );
      }

      const existingSession = await getAdminSession(
        request,
        env
      );

      if (existingSession) {
        return redirect("/admin");
      }

      const state = randomToken(32);

      const stateToken = await signState(
        {
          purpose: "oauth",
          state,
          exp: now() + OAUTH_STATE_SECONDS
        },
        env.SESSION_SECRET
      );

      const callback =
        `${url.origin}/auth/github/callback`;

      const githubUrl = new URL(
        "https://github.com/login/oauth/authorize"
      );

      githubUrl.searchParams.set(
        "client_id",
        env.GITHUB_CLIENT_ID
      );

      githubUrl.searchParams.set(
        "redirect_uri",
        callback
      );

      githubUrl.searchParams.set(
        "state",
        state
      );

      githubUrl.searchParams.set(
        "allow_signup",
        "false"
      );

      const response = redirect(githubUrl.toString());

      response.headers.append(
        "Set-Cookie",
        cookie(
          "puks_oauth_state",
          stateToken,
          OAUTH_STATE_SECONDS
        )
      );

      return response;
    }

    // ----------------------------------------------
    // GITHUB CALLBACK
    // ----------------------------------------------

    if (
      path === "/auth/github/callback" &&
      request.method === "GET"
    ) {
      if (!authConfigured(env)) {
        return new Response(
          "Authentication is not configured",
          { status: 503 }
        );
      }

      const code = url.searchParams.get("code");
      const receivedState = url.searchParams.get("state");

      const savedState = await verifyState(
        getCookie(request, "puks_oauth_state"),
        env.SESSION_SECRET
      );

      if (
        !code ||
        !receivedState ||
        !savedState ||
        savedState.purpose !== "oauth" ||
        savedState.state !== receivedState
      ) {
        return html(
          layout(
            "Login Error",
            `
            <main class="center">
              <section class="card">
                <h1>Login request expired</h1>
                <p>
                  Please return to the login page.
                </p>
                <a class="button" href="/admin">
                  Return to login
                </a>
              </section>
            </main>
            `
          ),
          403
        );
      }

      try {
        const tokenResponse = await fetch(
          "https://github.com/login/oauth/access_token",
          {
            method: "POST",
            headers: {
              Accept: "application/json",
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              client_id: env.GITHUB_CLIENT_ID,
              client_secret: env.GITHUB_CLIENT_SECRET,
              code,
              redirect_uri:
                `${url.origin}/auth/github/callback`
            })
          }
        );

        if (!tokenResponse.ok) {
          throw new Error("GitHub token exchange failed");
        }

        const tokenData: {
          access_token?: string;
          error?: string;
        } = await tokenResponse.json();

        if (
          tokenData.error ||
          !tokenData.access_token
        ) {
          throw new Error("GitHub token unavailable");
        }

        const userResponse = await fetch(
          "https://api.github.com/user",
          {
            headers: {
              Authorization:
                `Bearer ${tokenData.access_token}`,
              Accept: "application/vnd.github+json",
              "User-Agent": "puks-cloudflare-ddns",
              "X-GitHub-Api-Version": "2022-11-28"
            }
          }
        );

        if (!userResponse.ok) {
          throw new Error("GitHub identity lookup failed");
        }

        const githubUser =
          await userResponse.json() as GitHubUser;

        if (
          !Number.isSafeInteger(githubUser.id) ||
          String(githubUser.id) !==
            env.ADMIN_GITHUB_ID.trim()
        ) {
          return html(
            layout(
              "Access Denied",
              `
              <main class="center">
                <section class="card">
                  <h1>⛔ Access Denied</h1>
                  <p>
                    This GitHub account is not
                    an authorized administrator.
                  </p>
                  <a class="button" href="/">
                    Return Home
                  </a>
                </section>
              </main>
              `
            ),
            403
          );
        }

        const newSession = await createAdminSession(
          env,
          githubUser
        );

        const response = redirect("/admin");

        response.headers.append(
          "Set-Cookie",
          cookie(
            "puks_admin_session",
            newSession.sessionToken,
            SESSION_SECONDS,
            "Strict"
          )
        );

        clearCookie(
          response,
          "puks_oauth_state"
        );

        return response;
      } catch {
        return html(
          layout(
            "Authentication Failed",
            `
            <main class="center">
              <section class="card">
                <h1>Authentication Failed</h1>
                <p>
                  GitHub authentication could
                  not be completed.
                </p>
                <a class="button" href="/admin">
                  Return to login
                </a>
              </section>
            </main>
            `
          ),
          502
        );
      }
    }

    // ----------------------------------------------
    // LOGOUT WITH SERVER-SIDE REVOCATION
    // ----------------------------------------------

    if (
      path === "/auth/logout" &&
      request.method === "POST"
    ) {
      const session = await getAdminSession(
        request,
        env
      );

      if (!session) {
        return new Response(
          "Unauthorized",
          { status: 401 }
        );
      }

      const origin = request.headers.get("Origin");

      if (origin !== url.origin) {
        return new Response(
          "Forbidden",
          { status: 403 }
        );
      }

      const form = await request.formData();
      const csrf = form.get("csrf");

      if (typeof csrf !== "string") {
        return new Response(
          "Invalid CSRF token",
          { status: 403 }
        );
      }

      const csrfPayload = await verifyState(
        csrf,
        env.SESSION_SECRET
      );

      if (
        !csrfPayload ||
        csrfPayload.purpose !== "logout" ||
        csrfPayload.sid !== session.session_hash
      ) {
        return new Response(
          "Invalid CSRF token",
          { status: 403 }
        );
      }

      await revokeAdminSession(request, env);

      const response = redirect(
        "/admin?signed_out=1"
      );

      clearCookie(
        response,
        "puks_admin_session"
      );

      return response;
    }

    // ----------------------------------------------
    // ADMIN API PROTECTION
    // ----------------------------------------------

    if (path.startsWith("/api/admin/")) {
      const session = await getAdminSession(
        request,
        env
      );

      if (!session) {
        return json(
          {
            success: false,
            error: "Unauthorized"
          },
          401
        );
      }

      return json(
        {
          success: false,
          error: "Endpoint not implemented"
        },
        404
      );
    }

    // ----------------------------------------------
    // BLOCK UNKNOWN ADMIN ROUTES
    // ----------------------------------------------

    if (path.startsWith("/admin/")) {
      return new Response(
        "Not found",
        { status: 404 }
      );
    }

    return new Response(
      "Not found",
      { status: 404 }
    );
  }
};
