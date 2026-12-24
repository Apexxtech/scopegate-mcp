import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { mintDelegatedAgentToken } from "../src/auth.ts";
import { createScopeGateServer, type ScopeGateContext } from "../src/mcpServer.ts";

const SECRET = "test-secret-do-not-use-in-prod-0123456789abcdef";
const ISSUER = "https://auth.apexxtech.test";
const AUDIENCE = "https://scopegate.apexxtech.test/mcp";

let ctx: ScopeGateContext;
let baseUrl = "";

async function callMcp(
  method: string,
  params: Record<string, unknown> | undefined,
  headers: Record<string, string> = {}
) {
  const res = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  return { status: res.status, json: (await res.json()) as Record<string, any> };
}

before(async () => {
  ctx = createScopeGateServer({
    allowDemoTokenMint: false,
    auth: {
      issuer: ISSUER,
      audience: AUDIENCE,
      jwtSecret: SECRET,
      allowInsecureStaticKey: false,
      revokedTokenIds: new Set(["revoked-jti-001"]),
    },
  });
  await new Promise<void>((resolve) => ctx.server.listen(0, "127.0.0.1", resolve));
  const addr = ctx.server.address();
  if (!addr || typeof addr === "string") throw new Error("Failed to bind test server.");
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  await new Promise<void>((resolve, reject) => ctx.server.close((err) => (err ? reject(err) : resolve())));
});

describe("ScopeGate MCP v0.1 — Least Agency & StepGuard Lite E2E", () => {
  it("exposes /health and RFC 9728 OAuth protected-resource metadata", async () => {
    const health = await fetch(`${baseUrl}/health`);
    assert.equal(health.status, 200);
    const hJson = (await health.json()) as Record<string, any>;
    assert.equal(hJson.authMode, "STRICT_DELEGATED_OAUTH");

    const meta = await fetch(`${baseUrl}/.well-known/oauth-protected-resource`);
    assert.equal(meta.status, 200);
    const mJson = (await meta.json()) as Record<string, any>;
    assert.equal(mJson.resource, AUDIENCE);
    assert.ok(mJson.scopes_supported.includes("trip:cancel"));
  });

  it("blocks static API keys and missing credentials in strict OAuth mode", async () => {
    const noAuth = await callMcp("tools/list", {});
    assert.equal(noAuth.status, 401);

    const staticKey = await callMcp("tools/list", {}, { "X-API-Key": "sk-static-forever-key" });
    assert.equal(staticKey.status, 401);
    assert.equal(staticKey.json.error.data.decision, "DENIED_AUTH");
  });

  it("blocks confused-deputy token replay with wrong audience (Server A -> Server B)", async () => {
    const wrongAudToken = mintDelegatedAgentToken(
      {
        agentId: "agent:planner-01",
        delegatedBy: { sub: "user:emilio@apexxtech.io", role: "OPS_HEAD" },
        scopes: ["fleet:read"],
        issuer: ISSUER,
        audience: "https://other-mcp-server.example/mcp",
      },
      SECRET
    );
    const resp = await callMcp("tools/list", {}, { Authorization: `Bearer ${wrongAudToken}` });
    assert.equal(resp.status, 403);
    assert.equal(resp.json.error.data.decision, "DENIED_AUDIENCE");
  });

  it("blocks revoked token IDs (jti) cleanly", async () => {
    const revoked = mintDelegatedAgentToken(
      {
        agentId: "agent:rogue-01",
        delegatedBy: { sub: "user:emilio@apexxtech.io", role: "OPS_HEAD" },
        scopes: ["fleet:read"],
        issuer: ISSUER,
        audience: AUDIENCE,
        jti: "revoked-jti-001",
      },
      SECRET
    );
    const resp = await callMcp("tools/list", {}, { Authorization: `Bearer ${revoked}` });
    assert.equal(resp.status, 401);
    assert.equal(resp.json.error.data.decision, "DENIED_REVOKED");
  });

  it("allows scoped fleet read and idempotent trip booking (zero double-book)", async () => {
    const bookToken = mintDelegatedAgentToken(
      {
        agentId: "agent:dispatch-01",
        delegatedBy: { sub: "user:emilio@apexxtech.io", role: "OPERATOR" },
        scopes: ["fleet:read", "trip:book"],
        issuer: ISSUER,
        audience: AUDIENCE,
      },
      SECRET
    );
    const list = await callMcp(
      "tools/call",
      { name: "fleet_list_vehicles", arguments: { status: "READY" } },
      { Authorization: `Bearer ${bookToken}` }
    );
    assert.equal(list.status, 200);
    assert.ok(list.json.result.structuredContent.count >= 3);

    const first = await callMcp(
      "tools/call",
      {
        name: "trip_book",
        arguments: { vehicleId: "veh-101", route: "Depot North -> Port Gate B", idempotencyKey: "idem-001" },
      },
      { Authorization: `Bearer ${bookToken}` }
    );
    assert.equal(first.status, 200);
    assert.equal(first.json.result.structuredContent.duplicate, false);

    const retry = await callMcp(
      "tools/call",
      {
        name: "trip_book",
        arguments: { vehicleId: "veh-101", route: "Depot North -> Port Gate B", idempotencyKey: "idem-001" },
      },
      { Authorization: `Bearer ${bookToken}` }
    );
    assert.equal(retry.status, 200);
    assert.equal(retry.json.result.structuredContent.duplicate, true);
    assert.equal(
      retry.json.result.structuredContent.trip.id,
      first.json.result.structuredContent.trip.id
    );
  });

  it("denies trip_cancel when token lacks trip:cancel scope", async () => {
    const lowScope = mintDelegatedAgentToken(
      {
        agentId: "agent:booking-only",
        delegatedBy: { sub: "user:emilio@apexxtech.io", role: "OPERATOR" },
        scopes: ["fleet:read", "trip:book"],
        issuer: ISSUER,
        audience: AUDIENCE,
      },
      SECRET
    );
    const res = await callMcp(
      "tools/call",
      { name: "trip_cancel", arguments: { tripId: "trip-seed-001", reason: "Customer rescheduled" } },
      { Authorization: `Bearer ${lowScope}` }
    );
    assert.equal(res.status, 403);
    assert.equal(res.json.result.error, "INSUFFICIENT_SCOPE");
  });

  it("enforces MCP Elicitation human-approval gate even WITH trip:cancel scope", async () => {
    const cancelAgent = mintDelegatedAgentToken(
      {
        agentId: "agent:ops-copilot",
        delegatedBy: { sub: "user:operator@apexxtech.io", role: "OPERATOR" },
        scopes: ["trip:cancel"],
        issuer: ISSUER,
        audience: AUDIENCE,
      },
      SECRET
    );
    const paused = await callMcp(
      "tools/call",
      { name: "trip_cancel", arguments: { tripId: "trip-seed-001", reason: "Weather hold" } },
      { Authorization: `Bearer ${cancelAgent}` }
    );
    assert.equal(paused.status, 202);
    assert.equal(paused.json.result.status, "ELICITATION_REQUIRED");
    // Trip must STILL be ASSIGNED until human approves!
    assert.equal(ctx.store.trips.get("trip-seed-001")?.status, "ASSIGNED");

    const { elicitationId, nonce } = paused.json.result.elicitation;

    // Lower-role operator cannot self-approve
    const badApprove = await callMcp(
      "elicitation/respond",
      { elicitationId, nonce, approve: true, note: "Trying self-approval" },
      { Authorization: `Bearer ${cancelAgent}` }
    );
    assert.equal(badApprove.status, 400);
    assert.equal(ctx.store.trips.get("trip-seed-001")?.status, "ASSIGNED");

    // FLEET_SUPERVISOR approves cleanly
    const supervisor = mintDelegatedAgentToken(
      {
        agentId: "ui:supervisor-console",
        delegatedBy: { sub: "user:supervisor@apexxtech.io", role: "FLEET_SUPERVISOR" },
        scopes: ["trip:cancel", "audit:read"],
        issuer: ISSUER,
        audience: AUDIENCE,
      },
      SECRET
    );
    const approved = await callMcp(
      "elicitation/respond",
      { elicitationId, nonce, approve: true, note: "Confirmed storm warning" },
      { Authorization: `Bearer ${supervisor}` }
    );
    assert.equal(approved.status, 200);
    assert.equal(approved.json.result.status, "APPROVED");
    assert.equal(ctx.store.trips.get("trip-seed-001")?.status, "CANCELLED");
  });

  it("StepGuard Lite checkpoints, survives mid-run disconnect, and resumes with zero duplicate trips", async () => {
    const token = mintDelegatedAgentToken(
      {
        agentId: "agent:workflow-runner",
        delegatedBy: { sub: "user:emilio@apexxtech.io", role: "OPS_HEAD" },
        scopes: ["trip:book"],
        issuer: ISSUER,
        audience: AUDIENCE,
      },
      SECRET
    );
    const tripsBefore = ctx.store.trips.size;

    const failed = await callMcp(
      "tools/call",
      {
        name: "dispatch_workflow_run",
        arguments: { vehicleId: "veh-102", driverId: "drv-01", route: "Port Gate B -> Hub West", failAtStep: 4 },
      },
      { Authorization: `Bearer ${token}` }
    );
    assert.equal(failed.status, 200);
    const task1 = failed.json.result.structuredContent;
    assert.equal(task1.status, "FAILED_RETRYABLE");
    assert.equal(task1.currentStep, 3); // Step 3 (booking) already checkpointed!
    assert.equal(ctx.store.trips.size, tripsBefore + 1);

    const resumed = await callMcp(
      "tasks/resume",
      { taskId: task1.taskId },
      { Authorization: `Bearer ${token}` }
    );
    assert.equal(resumed.status, 200);
    const task2 = resumed.json.result;
    assert.equal(task2.status, "COMPLETED");
    assert.equal(task2.currentStep, 5);
    assert.equal(task2.contextDigest.length, 5);
    // Crucial check: resuming did NOT book a duplicate trip!
    assert.equal(ctx.store.trips.size, tripsBefore + 1);
  });

  it("keeps a valid SHA-256 provenance chain and detects tampering", () => {
    const checkOk = ctx.audit.verifyChain();
    assert.equal(checkOk.valid, true);
    assert.ok(checkOk.checkedCount >= 10);

    // Mutate entry #2 to simulate unauthorized log tampering
    ctx.audit.__unsafeMutateForTest(1, { reason: "Tampered audit message" });
    const checkBroken = ctx.audit.verifyChain();
    assert.equal(checkBroken.valid, false);
    assert.equal(checkBroken.brokenAtSeq, 2);
  });
});
