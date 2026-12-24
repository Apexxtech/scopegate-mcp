import crypto from "node:crypto";
import { createScopeGateServer } from "./mcpServer.ts";

const port = Number(process.env.PORT ?? 8080);
const allowDemoTokenMint = process.env.ALLOW_DEMO_TOKEN_MINT === "true";
const allowInsecureStaticKey = process.env.DEMO_INSECURE_STATIC_KEY === "true";

const jwtSecret =
  process.env.JWT_SECRET ??
  (allowDemoTokenMint
    ? crypto.randomBytes(32).toString("hex")
    : (() => {
        throw new Error("JWT_SECRET must be set (inject via GCP Secret Manager in Cloud Run).");
      })());

const { server } = createScopeGateServer({
  allowDemoTokenMint,
  corsOrigin: process.env.CORS_ORIGIN,
  auth: {
    issuer: process.env.MCP_ISSUER ?? "https://auth.apexxtech.io",
    audience: process.env.MCP_AUDIENCE ?? `http://localhost:${port}/mcp`,
    jwtSecret,
    allowInsecureStaticKey,
    demoStaticApiKey: process.env.DEMO_STATIC_API_KEY,
    revokedTokenIds: new Set<string>(),
  },
});

server.listen(port, "0.0.0.0", () => {
  console.log(
    JSON.stringify({
      msg: "scopegate-mcp listening",
      port,
      authMode: allowInsecureStaticKey ? "MIXED_DEMO_INSECURE" : "STRICT_DELEGATED_OAUTH",
      allowDemoTokenMint,
      endpoints: ["/health", "/.well-known/oauth-protected-resource", "/mcp", "/api/audit", "/api/audit/verify"],
    })
  );
});
