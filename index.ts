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

function cookieValue(request: Request, name: string): string | null {
  const cookies = request.headers.get("Cookie") || "";

  for (const part of cookies.split(";")) {
    const [key, ...value] = part.trim().split("=");

    if (key === name) {
      return value.join("=");
    }
  }

  return null;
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
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(
    Math.ceil(normalized.length / 4) * 4,
    "="
  );

  const binary = atob(padded);

  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

async function signingKey(secret: string): Promise<CryptoKey> {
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

async function sign(
  value: string,
  secret: string
): Promise<string> {
  const key = await signingKey(secret);

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(value)
  );

  return base64url(new Uint8Array(signature));
}

async function createToken(
  payload: object,
  secret: string
): Promise<string> {
  const data = base64url(
    encoder.encode(JSON.stringify(payload))
  );

  const signature = await sign(data, secret);

  return `${data}.${signature}`;
}

async function verifyToken(
  token: string | null,
  secret: string
): Promise<any | null> {
  if (!token || token.length > 4096) return null;

  try {
    const parts = token.split(".");

    if (parts.length !== 2) return null;

    const [data, signature] = parts;

    const key = await signingKey(secret);

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      decodeBase64url(signature),
      encoder.encode(data)
    );

    if (!valid) return null;

    const payload = JSON.parse(
      new TextDecoder().decode(decodeBase64url(data))
    );

    if (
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

function secureCookie(
  name: string,
  value: string,
  maxAge: number,
  sameSite: "Lax" | "Strict" = "Lax"
): string {
  return `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=${sameSite}; Max-Age=${maxAge}`;
}

function html(content: string, status = 200): Response {
  return new Response(content, {
    status,
    headers: {
      "Content-Type": "text/html; charset=UTF-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy":
        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    }
  });
}

function redirect(location: string): Response {
  return new Response(null, {
    status: 302,
    headers: {
      Location: location,
      "Cache-Control": "no-store"
    }
  });
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, char => {
    const replacements: Record<string, string> = {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;"
    };

    return replacements[char];
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    const configured = Boolean(
      env.GITHUB_CLIENT_ID &&
      env.GITHUB_CLIENT_SECRET &&
      env.ADMIN_GITHUB_ID &&
      env.SESSION_SECRET &&
      env.SESSION_SECRET.length >= 32
    );
    
// Temporary authentication configuration diagnostic
if (path === "/api/auth-check") {
  return Response.json({
    github_client_id: Boolean(env.GITHUB_CLIENT_ID),
    github_client_secret: Boolean(env.GITHUB_CLIENT_SECRET),
    admin_github_id: Boolean(env.ADMIN_GITHUB_ID),
    session_secret: Boolean(env.SESSION_SECRET),
    session_secret_valid:
      Boolean(env.SESSION_SECRET && env.SESSION_SECRET.length >= 32)
  });
}
    // Existing public health endpoint
    if (path === "/api/health") {
      return Response.json({
        success: true,
        service: "PUKS Cloudflare DDNS",
        status: "running"
      });
    }

    // Existing database health endpoint
    if (path === "/api/db-health") {
      try {
        const result = await env.DB
          .prepare("SELECT 1 AS connected")
          .first<{ connected: number }>();

        return Response.json({
          success: result?.connected === 1,
          database: "puks-ddns-db",
          status: result?.connected === 1
            ? "connected"
            : "error"
        });
      } catch {
        return Response.json(
          { success: false, status: "database unavailable" },
          { status: 503 }
        );
      }
    }

    // Never enable authentication with missing configuration
    if (!configured && (
      path.startsWith("/auth/") ||
      path === "/admin" ||
      path.startsWith("/admin/") ||
      path.startsWith("/api/admin/")
    )) {
      return new Response("Authentication is not configured", {
        status: 503
      });
    }

    // Begin GitHub OAuth login
    if (path === "/auth/github" && request.method === "GET") {
      const state = base64url(
        crypto.getRandomValues(new Uint8Array(32))
      );

      const now = Math.floor(Date.now() / 1000);

      const stateToken = await createToken(
        {
          state,
          exp: now + STATE_SECONDS
        },
        env.SESSION_SECRET
      );

      const callback = `${url.origin}/auth/github/callback`;

      const githubUrl = new URL(
        "https://github.com/login/oauth/authorize"
      );

      githubUrl.searchParams.set(
        "client_id",
        env.GITHUB_CLIENT_ID
      );

      githubUrl.searchParams.set("redirect_uri", callback);
      githubUrl.searchParams.set("state", state);
      githubUrl.searchParams.set("allow_signup", "false");

      const response = redirect(githubUrl.toString());

      response.headers.append(
        "Set-Cookie",
        secureCookie(
          "puks_oauth_state",
          stateToken,
          STATE_SECONDS
        )
      );

      return response;
    }

    // GitHub OAuth callback
    if (
      path === "/auth/github/callback" &&
      request.method === "GET"
    ) {
      const code = url.searchParams.get("code");
      const receivedState = url.searchParams.get("state");

      const stateCookie = cookieValue(
        request,
        "puks_oauth_state"
      );

      const savedState = await verifyToken(
        stateCookie,
        env.SESSION_SECRET
      );

      if (
        !code ||
        !receivedState ||
        !savedState ||
        typeof savedState.state !== "string" ||
        receivedState !== savedState.state
      ) {
        return html("<h2>Invalid or expired login request.</h2>", 403);
      }

      try {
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
          throw new Error("GitHub token exchange failed");
        }

        const tokenData: any = await tokenResponse.json();

        if (!tokenData.access_token) {
          throw new Error("GitHub did not return a token");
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

        const githubUser: any = await userResponse.json();

        // Only the configured GitHub numeric ID is admin
        if (
          !Number.isSafeInteger(githubUser.id) ||
          String(githubUser.id) !== env.ADMIN_GITHUB_ID.trim()
        ) {
          return html(
            "<h2>Access denied</h2><p>This GitHub account is not an administrator.</p>",
            403
          );
        }

        const now = Math.floor(Date.now() / 1000);

        const session = await createToken(
          {
            uid: githubUser.id,
            login: githubUser.login,
            exp: now + SESSION_SECONDS
          },
          env.SESSION_SECRET
        );

        const response = redirect("/admin");

        response.headers.append(
          "Set-Cookie",
          secureCookie(
            "puks_admin_session",
            session,
            SESSION_SECONDS,
            "Strict"
          )
        );

        response.headers.append(
          "Set-Cookie",
          secureCookie("puks_oauth_state", "", 0)
        );

        return response;
      } catch {
        return html(
          "<h2>GitHub authentication failed.</h2><p>Please try signing in again.</p>",
          502
        );
      }
    }

    // Verify administrator session
    const session = await verifyToken(
      cookieValue(request, "puks_admin_session"),
      env.SESSION_SECRET || ""
    );

    const isAdmin = Boolean(
      session &&
      Number.isSafeInteger(session.uid) &&
      String(session.uid) === env.ADMIN_GITHUB_ID?.trim()
    );

    // Protected administrator dashboard
    if (path === "/admin" && request.method === "GET") {
      if (!isAdmin) {
        return redirect("/auth/github");
      }

      const username = escapeHtml(
        String(session.login || "Administrator")
      );

      return html(`
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="UTF-8">
          <meta name="viewport"
                content="width=device-width, initial-scale=1">
          <title>PUKS DDNS Admin</title>
          <style>
            body {
              margin: 0;
              font-family: system-ui, sans-serif;
              background: #f4f5ff;
              color: #202040;
            }
            header {
              padding: 24px;
              color: white;
              background: linear-gradient(
                120deg, #4338ca, #7c3aed
              );
            }
            main {
              max-width: 960px;
              margin: 35px auto;
              padding: 20px;
            }
            .card {
              background: white;
              padding: 28px;
              border-radius: 16px;
              box-shadow: 0 8px 28px #24205b18;
            }
            button {
              background: #4f46e5;
              color: white;
              border: 0;
              padding: 12px 20px;
              border-radius: 8px;
              cursor: pointer;
            }
          </style>
        </head>
        <body>
          <header>
            <h1>🌐 PUKS Cloudflare DDNS</h1>
            <p>Administrator Control Panel</p>
          </header>

          <main>
            <div class="card">
              <h2>Welcome, ${username}! 👋</h2>
              <p>GitHub administrator authentication succeeded.</p>
              <p>Your dashboard is securely protected.</p>
              <p>
                User approvals, DNS management and statistics
                are coming next.
              </p>

              <form method="POST" action="/auth/logout">
                <button type="submit">Sign out</button>
              </form>
            </div>
          </main>
        </body>
        </html>
      `);
    }

    // Protect all admin API endpoints
    if (path.startsWith("/api/admin/")) {
      if (!isAdmin) {
        return Response.json(
          { success: false, error: "Unauthorized" },
          { status: 401 }
        );
      }

      return Response.json(
        { error: "Endpoint not implemented" },
        { status: 404 }
      );
    }

    // Logout
    if (
      path === "/auth/logout" &&
      request.method === "POST"
    ) {
      if (!isAdmin) {
        return new Response("Unauthorized", { status: 401 });
      }

      const response = redirect("/");

      response.headers.append(
        "Set-Cookie",
        secureCookie(
          "puks_admin_session",
          "",
          0,
          "Strict"
        )
      );

      return response;
    }

    // Block unimplemented admin routes
    if (path.startsWith("/admin/")) {
      return new Response("Not found", { status: 404 });
    }

    // Public homepage
    if (path === "/" && request.method === "GET") {
      return html(`
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="UTF-8">
          <meta name="viewport"
                content="width=device-width, initial-scale=1">
          <title>PUKS Cloudflare DDNS</title>
          <style>
            body {
              font-family: system-ui, sans-serif;
              text-align: center;
              background: #f4f5ff;
              padding: 60px 20px;
              color: #25234a;
            }
            a {
              display: inline-block;
              padding: 14px 24px;
              color: white;
              background: #4f46e5;
              border-radius: 10px;
              text-decoration: none;
            }
          </style>
        </head>
        <body>
          <h1>🌐 PUKS Cloudflare DDNS</h1>
          <p>Secure, approval-based Dynamic DNS.</p>
          <p>Our DDNS platform is under development.</p>
          <a href="/auth/github">Administrator Login</a>
        </body>
        </html>
      `);
    }

    return new Response("Not found", { status: 404 });
  }
};
