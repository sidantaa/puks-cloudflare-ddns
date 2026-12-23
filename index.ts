interface Env {
  DB: D1Database;
  GITHUB_CLIENT_ID: string;
  GITHUB_CLIENT_SECRET: string;
  ADMIN_GITHUB_ID: string;
  SESSION_SECRET: string;
}

const SESSION_SECONDS = 3600;
const STATE_SECONDS = 600;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const securityHeaders = {
  "Content-Type": "text/html; charset=UTF-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy":
    "default-src 'none'; style-src 'unsafe-inline'; " +
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
};

// --------------------------------------------------
// RESPONSE HELPERS
// --------------------------------------------------

function html(content: string, status = 200): Response {
  return new Response(content, {
    status,
    headers: securityHeaders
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

function json(data: unknown, status = 200): Response {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    }
  });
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

// --------------------------------------------------
// COOKIE HELPERS
// --------------------------------------------------

function getCookie(
  request: Request,
  name: string
): string | null {
  const cookieHeader = request.headers.get("Cookie") || "";

  for (const cookie of cookieHeader.split(";")) {
    const [key, ...value] = cookie.trim().split("=");

    if (key === name) {
      return value.join("=");
    }
  }

  return null;
}

function setCookie(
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

// --------------------------------------------------
// CRYPTOGRAPHIC HELPERS
// --------------------------------------------------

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

async function getSigningKey(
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

async function createSignedToken(
  payload: object,
  secret: string
): Promise<string> {
  const data = base64url(
    encoder.encode(JSON.stringify(payload))
  );

  const key = await getSigningKey(secret);

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(data)
  );

  return `${data}.${base64url(new Uint8Array(signature))}`;
}

async function verifySignedToken(
  token: string | null,
  secret: string
): Promise<Record<string, unknown> | null> {
  if (!token || token.length > 4096 || !secret) {
    return null;
  }

  try {
    const parts = token.split(".");

    if (parts.length !== 2) {
      return null;
    }

    const [data, signature] = parts;

    const key = await getSigningKey(secret);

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
      payload.exp <= Math.floor(Date.now() / 1000)
    ) {
      return null;
    }

    return payload;
  } catch {
    return null;
  }
}

// --------------------------------------------------
// AUTHENTICATION HELPERS
// --------------------------------------------------

function authConfigured(env: Env): boolean {
  return Boolean(
    env.GITHUB_CLIENT_ID &&
    env.GITHUB_CLIENT_SECRET &&
    env.ADMIN_GITHUB_ID &&
    env.SESSION_SECRET &&
    env.SESSION_SECRET.length >= 32
  );
}

async function getAdminSession(
  request: Request,
  env: Env
): Promise<Record<string, unknown> | null> {
  if (!authConfigured(env)) {
    return null;
  }

  const session = await verifySignedToken(
    getCookie(request, "puks_admin_session"),
    env.SESSION_SECRET
  );

  if (
    !session ||
    session.role !== "admin" ||
    !Number.isSafeInteger(session.uid) ||
    String(session.uid) !== env.ADMIN_GITHUB_ID.trim()
  ) {
    return null;
  }

  return session;
}

function clearAuthCookies(response: Response): Response {
  response.headers.append(
    "Set-Cookie",
    setCookie("puks_oauth_state", "", 0)
  );

  response.headers.append(
    "Set-Cookie",
    setCookie("puks_admin_session", "", 0, "Strict")
  );

  return response;
}

// --------------------------------------------------
// PAGE STYLES
// --------------------------------------------------

const styles = `
  :root {
    color-scheme: light;
    --primary: #6366f1;
    --secondary: #9333ea;
    --background: #f5f3ff;
    --text: #1e1b4b;
    --card: #ffffff;
  }

  * {
    box-sizing: border-box;
  }

  body {
    margin: 0;
    min-height: 100vh;
    font-family: system-ui, -apple-system,
      BlinkMacSystemFont, "Segoe UI", sans-serif;
    background: var(--background);
    color: var(--text);
  }

  .center-page {
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 100vh;
    padding: 24px;
  }

  .card {
    background: var(--card);
    border-radius: 22px;
    padding: 40px;
    width: 100%;
    max-width: 460px;
    box-shadow: 0 20px 60px rgba(76, 29, 149, 0.12);
    text-align: center;
  }

  .logo {
    font-size: 46px;
    margin-bottom: 12px;
  }

  h1 {
    font-size: 28px;
    margin: 10px 0;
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
    text-decoration: none;
    font-size: 15px;
    font-weight: 600;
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

  .muted {
    font-size: 13px;
    color: #94a3b8;
    margin-top: 25px;
  }

  .dashboard-header {
    padding: 25px;
    background: linear-gradient(
      135deg,
      #4338ca,
      #7c3aed
    );
    color: white;
  }

  .dashboard-header h1 {
    margin: 0;
  }

  .dashboard-container {
    max-width: 1100px;
    margin: 35px auto;
    padding: 20px;
  }

  .dashboard-card {
    background: white;
    border-radius: 18px;
    padding: 30px;
    box-shadow: 0 10px 35px rgba(76, 29, 149, 0.08);
  }

  .badge {
    display: inline-block;
    padding: 8px 14px;
    background: #dcfce7;
    color: #166534;
    border-radius: 20px;
    font-size: 13px;
    font-weight: 600;
  }

  @media (max-width: 480px) {
    .card {
      padding: 28px 20px;
    }

    h1 {
      font-size: 24px;
    }
  }
`;

// --------------------------------------------------
// HTML LAYOUT
// --------------------------------------------------

function layout(title: string, content: string): string {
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
      ${content}
    </body>
    </html>
  `;
}

// --------------------------------------------------
// PUBLIC HOMEPAGE
// --------------------------------------------------

function homePage(): Response {
  return html(
    layout(
      "PUKS Cloudflare DDNS",
      `
      <main class="center-page">
        <section class="card">
          <div class="logo">🌐</div>

          <h1>PUKS Cloudflare DDNS</h1>

          <p>
            A secure, open-source Dynamic DNS platform
            powered by Cloudflare Workers.
          </p>

          <p>
            Registration requires administrator approval.
          </p>

          <a class="button" href="/admin">
            Administrator Portal
          </a>

          <div class="muted">
            DDNS services are currently under development.
          </div>
        </section>
      </main>
      `
    )
  );
}

// --------------------------------------------------
// ADMIN LOGIN PAGE
// --------------------------------------------------

function adminLoginPage(): Response {
  return html(
    layout(
      "PUKS DDNS Administrator Login",
      `
      <main class="center-page">
        <section class="card">
          <div class="logo">🔐</div>

          <h1>Administrator Login</h1>

          <p>
            Welcome to PUKS Cloudflare DDNS.
          </p>

          <p>
            Sign in using your authorized GitHub account
            to access the administrator dashboard.
          </p>

          <a class="button" href="/auth/github">
            Sign in with GitHub
          </a>

          <div class="muted">
            Authorized administrators only.
          </div>
        </section>
      </main>
      `
    )
  );
}

// --------------------------------------------------
// ADMIN DASHBOARD
// --------------------------------------------------

function adminDashboard(
  session: Record<string, unknown>
): Response {
  const username = escapeHtml(
    String(session.login || "Administrator")
  );

  return html(
    layout(
      "PUKS DDNS Admin Dashboard",
      `
      <header class="dashboard-header">
        <h1>🌐 PUKS Cloudflare DDNS</h1>
        <p style="color:#e0e7ff">
          Administrator Control Panel
        </p>
      </header>

      <main class="dashboard-container">
        <section class="dashboard-card">
          <span class="badge">
            ● Authenticated Administrator
          </span>

          <h2>Welcome, ${username}! 👋</h2>

          <p>
            Your GitHub administrator authentication
            is working.
          </p>

          <p>
            This is the first version of your
            administrator dashboard.
          </p>

          <p>
            User approvals, DNS management, statistics,
            and audit logs will be added next.
          </p>

          <form method="POST" action="/auth/logout">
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

// --------------------------------------------------
// MAIN CLOUDFLARE WORKER
// --------------------------------------------------

export default {
  async fetch(
    request: Request,
    env: Env
  ): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    // ----------------------------------------------
    // PUBLIC HEALTH CHECK
    // ----------------------------------------------

    if (path === "/api/health" && request.method === "GET") {
      return json({
        success: true,
        service: "PUKS Cloudflare DDNS",
        status: "running"
      });
    }

    // ----------------------------------------------
    // DATABASE HEALTH CHECK
    // ----------------------------------------------

    if (path === "/api/db-health" && request.method === "GET") {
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
    // PUBLIC HOMEPAGE
    // ----------------------------------------------

    if (path === "/" && request.method === "GET") {
      return homePage();
    }

    // ----------------------------------------------
    // ADMINISTRATOR LOGIN PAGE
    // ----------------------------------------------

    if (path === "/admin" && request.method === "GET") {
      if (!authConfigured(env)) {
        return html(
          layout(
            "Configuration Error",
            `
            <main class="center-page">
              <section class="card">
                <h1>Configuration Error</h1>
                <p>
                  Administrator authentication
                  is not configured.
                </p>
              </section>
            </main>
            `
          ),
          503
        );
      }

      const session = await getAdminSession(request, env);

      if (!session) {
        return adminLoginPage();
      }

      return adminDashboard(session);
    }

    // ----------------------------------------------
    // START GITHUB OAUTH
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

      // Already authenticated? Go to dashboard.
      const existingSession = await getAdminSession(
        request,
        env
      );

      if (existingSession) {
        return redirect("/admin");
      }

      const state = base64url(
        crypto.getRandomValues(new Uint8Array(32))
      );

      const now = Math.floor(Date.now() / 1000);

      const stateToken = await createSignedToken(
        {
          purpose: "oauth",
          state,
          exp: now + STATE_SECONDS
        },
        env.SESSION_SECRET
      );

      const callbackUrl =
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
        callbackUrl
      );

      githubUrl.searchParams.set("state", state);
      githubUrl.searchParams.set("allow_signup", "false");

      const response = redirect(githubUrl.toString());

      response.headers.append(
        "Set-Cookie",
        setCookie(
          "puks_oauth_state",
          stateToken,
          STATE_SECONDS
        )
      );

      return response;
    }

    // ----------------------------------------------
    // GITHUB OAUTH CALLBACK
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

      const stateCookie = getCookie(
        request,
        "puks_oauth_state"
      );

      const savedState = await verifySignedToken(
        stateCookie,
        env.SESSION_SECRET
      );

      if (
        !code ||
        !receivedState ||
        !savedState ||
        savedState.purpose !== "oauth" ||
        typeof savedState.state !== "string" ||
        savedState.state !== receivedState
      ) {
        return html(
          layout(
            "Login Error",
            `
            <main class="center-page">
              <section class="card">
                <h1>Login request expired</h1>
                <p>
                  The GitHub authentication request
                  was invalid or expired.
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
        // Exchange authorization code for access token.
        const tokenResponse = await fetch(
          "https://github.com/login/oauth/access_token",
          {
            method: "POST",
            headers: {
              "Accept": "application/json",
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
          throw new Error("Token exchange failed");
        }

        const tokenData: {
          access_token?: string;
          error?: string;
        } = await tokenResponse.json();

        if (!tokenData.access_token || tokenData.error) {
          throw new Error("GitHub token unavailable");
        }

        // Retrieve authenticated GitHub identity.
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

        const githubUser: {
          id?: number;
          login?: string;
        } = await userResponse.json();

        // Enforce administrator identity.
        if (
          !Number.isSafeInteger(githubUser.id) ||
          String(githubUser.id) !==
            env.ADMIN_GITHUB_ID.trim()
        ) {
          return html(
            layout(
              "Access Denied",
              `
              <main class="center-page">
                <section class="card">
                  <div class="logo">⛔</div>
                  <h1>Access Denied</h1>
                  <p>
                    This GitHub account is not authorized
                    to administer PUKS Cloudflare DDNS.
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

        // Create administrator session.
        const now = Math.floor(Date.now() / 1000);

        const sessionToken = await createSignedToken(
          {
            role: "admin",
            uid: githubUser.id,
            login: githubUser.login || "Administrator",
            exp: now + SESSION_SECONDS
          },
          env.SESSION_SECRET
        );

        const response = redirect("/admin");

        response.headers.append(
          "Set-Cookie",
          setCookie(
            "puks_admin_session",
            sessionToken,
            SESSION_SECONDS,
            "Strict"
          )
        );

        // Clear temporary OAuth state.
        response.headers.append(
          "Set-Cookie",
          setCookie("puks_oauth_state", "", 0)
        );

        return response;
      } catch {
        return html(
          layout(
            "Authentication Failed",
            `
            <main class="center-page">
              <section class="card">
                <div class="logo">⚠️</div>
                <h1>Authentication Failed</h1>
                <p>
                  GitHub authentication could not
                  be completed.
                </p>
                <p>
                  Return to the login page before
                  starting another attempt.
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
    // LOGOUT
    // ----------------------------------------------

    if (
      path === "/auth/logout" &&
      request.method === "POST"
    ) {
      const session = await getAdminSession(request, env);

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

      return clearAuthCookies(redirect("/"));
    }

    // ----------------------------------------------
    // PROTECTED ADMIN API
    // ----------------------------------------------

    if (path.startsWith("/api/admin/")) {
      const session = await getAdminSession(request, env);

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
    // BLOCK UNIMPLEMENTED ADMIN ROUTES
    // ----------------------------------------------

    if (path.startsWith("/admin/")) {
      return new Response(
        "Not found",
        { status: 404 }
      );
    }

    // ----------------------------------------------
    // DEFAULT RESPONSE
    // ----------------------------------------------

    return new Response(
      "Not found",
      { status: 404 }
    );
  }
};
