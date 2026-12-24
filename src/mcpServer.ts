import http from "node:http";
import { ProvenanceLog } from "./audit.ts";
import { AuthError, mintDelegatedAgentToken, verifyAuthorizationHeader, type AuthConfig } from "./auth.ts";
import { SyntheticOpsStore } from "./store.ts";
import { resumeDispatchWorkflow } from "./tasks.ts";
import { getToolSpec, handleElicitationResponse, handleToolCall, TOOL_REGISTRY } from "./tools.ts";
import type { DelegatedActor, JsonRpcRequest, JsonRpcResponse, Scope } from "./types.ts";

export interface ServerOptions {
  auth: AuthConfig;
  allowDemoTokenMint: boolean;
  /** Optional override for CORS origin (defaults to localhost dev only; restrict in prod). */
  corsOrigin?: string;
}

export interface ScopeGateContext {
  store: SyntheticOpsStore;
  audit: ProvenanceLog;
  options: ServerOptions;
  server: http.Server;
}

function sendJson(res: http.ServerResponse, statusCode: number, payload: unknown, corsOrigin?: string): void {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...(corsOrigin ? { "Access-Control-Allow-Origin": corsOrigin } : {}),
  });
  res.end(body);
}

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of req) {
    bytes += chunk.length;
    if (bytes > 1_048_576) {
      throw new Error("Request body exceeds 1 MB limit.");
    }
    chunks.push(chunk as Buffer);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw) as Record<string, unknown>;
}

export function createScopeGateServer(options: ServerOptions): ScopeGateContext {
  const store = new SyntheticOpsStore();
  const audit = new ProvenanceLog();

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    const method = req.method ?? "GET";

    if (method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": options.corsOrigin ?? "http://localhost:3000",
        "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type,Authorization,X-API-Key",
      });
      res.end();
      return;
    }

    try {
      // Cloud Run liveness/readiness endpoint
      if (method === "GET" && url.pathname === "/health") {
        sendJson(
          res,
          200,
          {
            status: "ok",
            service: "scopegate-mcp",
            version: "0.1.0",
            authMode: options.auth.allowInsecureStaticKey ? "MIXED_DEMO_INSECURE" : "STRICT_DELEGATED_OAUTH",
            auditIntegrity: audit.verifyChain(),
          },
          options.corsOrigin
        );
        return;
      }

      // RFC 9728 OAuth 2.1 Protected Resource Metadata for modern MCP clients
      if (method === "GET" && url.pathname === "/.well-known/oauth-protected-resource") {
        sendJson(
          res,
          200,
          {
            resource: options.auth.audience,
            authorization_servers: [options.auth.issuer],
            scopes_supported: ["fleet:read", "trip:book", "trip:assign", "trip:cancel", "vehicle:ground", "audit:read"],
            bearer_methods_supported: ["header"],
            resource_documentation: "https://github.com/Apexxtech/scopegate-mcp",
          },
          options.corsOrigin
        );
        return;
      }

      // Dev-only token mint helper (STRICTLY disabled in production)
      if (method === "POST" && url.pathname === "/api/dev/mint-token") {
        if (!options.allowDemoTokenMint) {
          sendJson(res, 403, { error: "Token mint endpoint is disabled in production." }, options.corsOrigin);
          return;
        }
        const body = await readJsonBody(req);
        const token = mintDelegatedAgentToken(
          {
            agentId: String(body.agentId ?? "agent:dispatch-bot-01"),
            delegatedBy: (body.delegatedBy as DelegatedActor) ?? {
              sub: "user:emilio@apexxtech.io",
              role: "OPS_HEAD",
            },
            scopes: Array.isArray(body.scopes)
              ? (body.scopes as Scope[])
              : (["fleet:read", "trip:book"] as Scope[]),
            issuer: options.auth.issuer,
            audience: String(body.audience ?? options.auth.audience),
            ttlSeconds: typeof body.ttlSeconds === "number" ? body.ttlSeconds : 900,
          },
          options.auth.jwtSecret
        );
        sendJson(res, 200, { access_token: token, token_type: "Bearer" }, options.corsOrigin);
        return;
      }

      // Read-only state & audit endpoints (protected with Bearer token or audit:read)
      if (method === "GET" && url.pathname === "/api/audit/verify") {
        sendJson(res, 200, audit.verifyChain(), options.corsOrigin);
        return;
      }

      if (method === "GET" && url.pathname === "/api/audit") {
        const principal = verifyAuthorizationHeader(
          req.headers.authorization,
          typeof req.headers["x-api-key"] === "string" ? req.headers["x-api-key"] : undefined,
          options.auth
        );
        if (principal.authMode === "DELEGATED_OAUTH" && !principal.scopes.has("audit:read")) {
          sendJson(res, 403, { error: "INSUFFICIENT_SCOPE", requiredScope: "audit:read" }, options.corsOrigin);
          return;
        }
        sendJson(
          res,
          200,
          { entries: audit.list(), integrity: audit.verifyChain() },
          options.corsOrigin
        );
        return;
      }

      if (method === "GET" && url.pathname === "/api/state") {
        sendJson(res, 200, store.snapshot(), options.corsOrigin);
        return;
      }

      // Streamable HTTP MCP JSON-RPC 2.0 endpoint
      if (method === "POST" && url.pathname === "/mcp") {
        const rpc = (await readJsonBody(req)) as unknown as JsonRpcRequest;
        const rpcId = rpc.id ?? null;

        if (rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
          const errResp: JsonRpcResponse = {
            jsonrpc: "2.0",
            id: rpcId,
            error: { code: -32600, message: "Invalid JSON-RPC 2.0 request." },
          };
          sendJson(res, 400, errResp, options.corsOrigin);
          return;
        }

        // Authenticate every MCP call (except unauthenticated discovery ping if desired; here we require auth on ALL calls!)
        let principal;
        try {
          principal = verifyAuthorizationHeader(
            req.headers.authorization,
            typeof req.headers["x-api-key"] === "string" ? req.headers["x-api-key"] : undefined,
            options.auth
          );
        } catch (err) {
          const code = err instanceof AuthError ? err.code : "DENIED_AUTH";
          const msg = err instanceof Error ? err.message : "Authentication failed.";
          audit.append({
            authMode: req.headers["x-api-key"] ? "STATIC_API_KEY" : "NONE",
            agentId: "unverified",
            delegatedBy: "unverified",
            toolName: rpc.method,
            args: rpc.params,
            decision: code,
            reason: msg,
          });
          sendJson(
            res,
            code === "DENIED_AUTH" || code === "DENIED_REVOKED" ? 401 : 403,
            {
              jsonrpc: "2.0",
              id: rpcId,
              error: { code: -32001, message: msg, data: { decision: code } },
            },
            options.corsOrigin
          );
          return;
        }

        const params = (rpc.params ?? {}) as Record<string, unknown>;

        if (rpc.method === "initialize") {
          sendJson(
            res,
            200,
            {
              jsonrpc: "2.0",
              id: rpcId,
              result: {
                protocolVersion: "2026-07-28",
                capabilities: {
                  tools: { listChanged: false },
                  tasks: { resume: true },
                  elicitation: { humanApproval: true },
                },
                serverInfo: { name: "scopegate-mcp", version: "0.1.0" },
                principal: {
                  agentId: principal.agentId,
                  delegatedBy: principal.delegatedBy,
                  authMode: principal.authMode,
                  scopes: [...principal.scopes],
                },
              },
            },
            options.corsOrigin
          );
          return;
        }

        if (rpc.method === "tools/list") {
          sendJson(
            res,
            200,
            {
              jsonrpc: "2.0",
              id: rpcId,
              result: {
                tools: TOOL_REGISTRY.map((t) => ({
                  name: t.name,
                  description: t.description,
                  inputSchema: t.inputSchema,
                  annotations: {
                    requiredScope: t.requiredScope,
                    riskLevel: t.riskLevel,
                    requiresElicitation: t.requiresElicitation,
                  },
                })),
              },
            },
            options.corsOrigin
          );
          return;
        }

        if (rpc.method === "tools/call") {
          const name = String(params.name ?? "");
          const args = (params.arguments ?? {}) as Record<string, unknown>;
          if (!getToolSpec(name)) {
            sendJson(
              res,
              404,
              {
                jsonrpc: "2.0",
                id: rpcId,
                error: { code: -32601, message: `Tool '${name}' not found.` },
              },
              options.corsOrigin
            );
            return;
          }
          const outcome = handleToolCall(name, args, principal, store, audit);
          const httpCode = outcome.status === "DENIED_SCOPE" ? 403 : outcome.status === "ELICITATION_REQUIRED" ? 202 : 200;
          sendJson(res, httpCode, { jsonrpc: "2.0", id: rpcId, result: outcome.body }, options.corsOrigin);
          return;
        }

        if (rpc.method === "elicitation/respond") {
          const result = handleElicitationResponse(
            {
              elicitationId: String(params.elicitationId ?? ""),
              nonce: String(params.nonce ?? ""),
              approve: Boolean(params.approve),
              note: typeof params.note === "string" ? params.note : undefined,
            },
            principal,
            store,
            audit
          );
          sendJson(res, 200, { jsonrpc: "2.0", id: rpcId, result }, options.corsOrigin);
          return;
        }

        if (rpc.method === "tasks/get") {
          const task = store.tasks.get(String(params.taskId ?? ""));
          if (!task) {
            sendJson(
              res,
              404,
              { jsonrpc: "2.0", id: rpcId, error: { code: -32004, message: "Task not found." } },
              options.corsOrigin
            );
            return;
          }
          sendJson(res, 200, { jsonrpc: "2.0", id: rpcId, result: task }, options.corsOrigin);
          return;
        }

        if (rpc.method === "tasks/resume") {
          const task = resumeDispatchWorkflow(String(params.taskId ?? ""), store, audit, principal);
          sendJson(res, 200, { jsonrpc: "2.0", id: rpcId, result: task }, options.corsOrigin);
          return;
        }

        sendJson(
          res,
          404,
          {
            jsonrpc: "2.0",
            id: rpcId,
            error: { code: -32601, message: `Method '${rpc.method}' not found.` },
          },
          options.corsOrigin
        );
        return;
      }

      sendJson(res, 404, { error: "Not found" }, options.corsOrigin);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Internal server error";
      sendJson(res, 400, { error: msg }, options.corsOrigin);
    }
  });

  return { store, audit, options, server };
}
