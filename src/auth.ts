import crypto from "node:crypto";
import type { AgentTokenClaims, DelegatedActor, Scope, VerifiedPrincipal } from "./types.ts";

export interface AuthConfig {
  /** Expected issuer URL (e.g., https://auth.apexxtech.io). */
  issuer: string;
  /** Expected RFC 9728 / MCP server resource audience (prevents confused-deputy replay). */
  audience: string;
  /** HMAC signing secret for local/demo mode. In Cloud Run production, inject via Secret Manager or swap for JWKS RS256/ES256 verifier. */
  jwtSecret: string;
  /** Explicitly disabled by default. Only enable when demonstrating insecure static API key anti-pattern. */
  allowInsecureStaticKey: boolean;
  demoStaticApiKey?: string;
  revokedTokenIds: Set<string>;
}

export class AuthError extends Error {
  code: "DENIED_AUTH" | "DENIED_AUDIENCE" | "DENIED_REVOKED";
  constructor(code: "DENIED_AUTH" | "DENIED_AUDIENCE" | "DENIED_REVOKED", message: string) {
    super(message);
    this.code = code;
  }
}

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input)
    .toString("base64")
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

function base64UrlDecode(input: string): string {
  const normalized = input.replaceAll("-", "+").replaceAll("_", "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, "base64").toString("utf8");
}

function signHs256(signingInput: string, secret: string): string {
  return base64UrlEncode(crypto.createHmac("sha256", secret).update(signingInput).digest());
}

/**
 * Mints a short-lived, audience-bound, delegated agent JWT (RFC 8693 `act` style).
 * Intended for tests and local demos when `ALLOW_DEMO_TOKEN_MINT=true`.
 */
export function mintDelegatedAgentToken(
  params: {
    agentId: string;
    delegatedBy: DelegatedActor;
    scopes: Scope[];
    issuer: string;
    audience: string;
    ttlSeconds?: number;
    jti?: string;
  },
  secret: string,
  nowSec = Math.floor(Date.now() / 1000)
): string {
  const header = { alg: "HS256", typ: "JWT" };
  const payload: AgentTokenClaims = {
    sub: params.agentId,
    iss: params.issuer,
    aud: params.audience,
    iat: nowSec,
    exp: nowSec + (params.ttlSeconds ?? 900), // 15-minute default (least lifetime)
    jti: params.jti ?? crypto.randomUUID(),
    scope: params.scopes.join(" "),
    act: params.delegatedBy,
  };

  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const signature = signHs256(`${encodedHeader}.${encodedPayload}`, secret);
  return `${encodedHeader}.${encodedPayload}.${signature}`;
}

export function verifyAuthorizationHeader(
  authHeader: string | undefined,
  apiKeyHeader: string | undefined,
  config: AuthConfig,
  nowSec = Math.floor(Date.now() / 1000)
): VerifiedPrincipal {
  // 1. Handle static API key attempts explicitly
  if (apiKeyHeader && !authHeader) {
    if (!config.allowInsecureStaticKey) {
      throw new AuthError(
        "DENIED_AUTH",
        "Static API keys are disabled. Provide an audience-bound delegated OAuth Bearer token."
      );
    }
    if (
      config.demoStaticApiKey &&
      apiKeyHeader.length === config.demoStaticApiKey.length &&
      crypto.timingSafeEqual(Buffer.from(apiKeyHeader), Buffer.from(config.demoStaticApiKey))
    ) {
      return {
        authMode: "STATIC_API_KEY",
        agentId: "unknown-static-key-caller",
        delegatedBy: "unattributed",
        delegatorRole: "UNKNOWN",
        audience: config.audience,
        tokenId: "static-key",
        scopes: new Set<Scope>(["fleet:read", "trip:book", "trip:assign", "trip:cancel", "vehicle:ground"]),
      };
    }
    throw new AuthError("DENIED_AUTH", "Invalid static API key.");
  }

  // 2. Require Bearer token for delegated OAuth mode
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    throw new AuthError("DENIED_AUTH", "Missing Bearer access token in Authorization header.");
  }

  const token = authHeader.slice("Bearer ".length).trim();
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new AuthError("DENIED_AUTH", "Malformed JWT token.");
  }

  const [encodedHeader, encodedPayload, providedSig] = parts;
  let header: { alg?: string; typ?: string };
  let claims: AgentTokenClaims;

  try {
    header = JSON.parse(base64UrlDecode(encodedHeader));
    claims = JSON.parse(base64UrlDecode(encodedPayload));
  } catch {
    throw new AuthError("DENIED_AUTH", "Unable to parse JWT header or claims.");
  }

  if (header.alg !== "HS256") {
    throw new AuthError("DENIED_AUTH", `Unsupported JWT algorithm: ${header.alg ?? "none"}`);
  }

  const expectedSig = signHs256(`${encodedHeader}.${encodedPayload}`, config.jwtSecret);
  if (
    providedSig.length !== expectedSig.length ||
    !crypto.timingSafeEqual(Buffer.from(providedSig), Buffer.from(expectedSig))
  ) {
    throw new AuthError("DENIED_AUTH", "Invalid token signature.");
  }

  if (claims.iss !== config.issuer) {
    throw new AuthError("DENIED_AUTH", `Untrusted token issuer: ${claims.iss}`);
  }

  // Confused-deputy defense: token minted for Server A MUST NOT work on Server B
  if (claims.aud !== config.audience) {
    throw new AuthError(
      "DENIED_AUDIENCE",
      `Audience mismatch: token is bound to '${claims.aud}', expected '${config.audience}'.`
    );
  }

  if (typeof claims.exp !== "number" || claims.exp <= nowSec) {
    throw new AuthError("DENIED_AUTH", "Token has expired.");
  }

  if (!claims.jti || config.revokedTokenIds.has(claims.jti)) {
    throw new AuthError("DENIED_REVOKED", `Token '${claims.jti ?? "missing"}' has been revoked.`);
  }

  if (!claims.sub || !claims.act?.sub) {
    throw new AuthError(
      "DENIED_AUTH",
      "Missing dedicated agent identity (`sub`) or human delegation claim (`act.sub`)."
    );
  }

  const scopes = new Set<Scope>(
    (claims.scope ?? "")
      .split(/\s+/)
      .map((s) => s.trim())
      .filter(Boolean) as Scope[]
  );

  return {
    authMode: "DELEGATED_OAUTH",
    agentId: claims.sub,
    delegatedBy: claims.act.sub,
    delegatorRole: claims.act.role ?? "OPERATOR",
    audience: claims.aud,
    tokenId: claims.jti,
    scopes,
  };
}
