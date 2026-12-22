interface Env {
  DB: D1Database;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return Response.json({
        success: true,
        service: "PUKS Cloudflare DDNS",
        status: "running"
      });
    }

    if (url.pathname === "/api/db-health") {
      try {
        const result = await env.DB
          .prepare("SELECT 1 AS connected")
          .first<{ connected: number }>();

        return Response.json({
          success: result?.connected === 1,
          database: "puks-ddns-db",
          status: result?.connected === 1 ? "connected" : "error"
        });
      } catch {
        return Response.json(
          {
            success: false,
            status: "database unavailable"
          },
          { status: 503 }
        );
      }
    }

    return new Response(
      `<!DOCTYPE html>
      <html lang="en">
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>PUKS Cloudflare DDNS</title>
      </head>
      <body>
        <h1>🌐 PUKS Cloudflare DDNS</h1>
        <p>Welcome to our Dynamic DNS platform!</p>
        <p>Registration requires administrator approval.</p>
        <p>Our DDNS service is currently under development.</p>
      </body>
      </html>`,
      {
        headers: {
          "Content-Type": "text/html; charset=UTF-8"
        }
      }
    );
  }
};
