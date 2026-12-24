# ScopeGate MCP v0.1

> **Secure Agent-Native Web reference server** demonstrating **Least Agency** over the Model Context Protocol (MCP): delegated OAuth 2.1 identity, audience-bound confused-deputy defense, human-approval **Elicitation** gates, **StepGuard Lite** idempotent task checkpoints, and an append-only SHA-256 provenance log.

Built by **APEXXTECH GLOBAL LLC** as part of our open **70 / 20 / 10 AI Engineering** sprint ahead of Google Workspace's February 1, 2027 MCP mandate. Uses **100% synthetic fleet/ops data** and **zero runtime npm dependencies**.

---

## Why This Exists

Industry scans consistently show the same gap: MCP won the connectivity layer, **not the trust layer**. Most open-source MCP servers still rely on static API keys or personal access tokens instead of delegated OAuth, leaving enterprises exposed to OWASP's top agentic risks (**ASI02 Tool Misuse** and **ASI03 Identity & Privilege Abuse**).

**ScopeGate MCP** shows the working reference pattern in clean, readable TypeScript:

1. **Dedicated Agent Identity + Human Delegation (`src/auth.ts`)** — Rejects static API keys by default. Verifies short-lived JWTs with `sub` (agent ID), RFC 8693 `act.sub` (human delegator), strict `aud` audience check (blocks confused-deputy replay), `jti` revocation list, and fine-grained scopes (`fleet:read`, `trip:book`, `trip:cancel`, `vehicle:ground`, `audit:read`).
2. **RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`)** — Advertises required issuer, resource URI, and supported scopes to OAuth 2.1-capable MCP clients.
3. **MCP Elicitation Human-Approval Gate (`src/tools.ts`)** — Low/medium-risk tools run inside scope; **high-risk destructive actions** (`trip_cancel`, `vehicle_ground`) pause with a one-time nonce and require an authorized human role (`FLEET_SUPERVISOR` or `OPS_HEAD`) to approve. Lower-role self-approval is blocked.
4. **StepGuard Lite — Checkpointed Long-Horizon Tasks (`src/tasks.ts`)** — A 5-step dispatch workflow supporting fault injection (`failAtStep`), step checkpoints, compact `contextDigest` summaries, and `tasks/resume` with **zero duplicate writes**.
5. **SHA-256 Hash-Chained Provenance Log (`src/audit.ts`)** — Every allow, deny, audience mismatch, elicitation, and checkpoint is recorded with an args digest (secrets redacted) and verifiable via `/api/audit/verify`.

---

## Quick Start (Zero `npm install` Needed on Node 22.6+ / 24)

```bash
# Run the full 9-scenario E2E security & reliability test suite
npm test

# Start locally with dev-only token minting enabled
npm run dev
```

### Example: Mint a Scoped Delegated Token & Call `/mcp`

```bash
# 1. Mint a 15-minute token scoped ONLY to fleet:read + trip:book
TOKEN=$(curl -s -X POST http://localhost:8080/api/dev/mint-token \
  -H 'Content-Type: application/json' \
  -d '{"agentId":"agent:dispatch-01","scopes":["fleet:read","trip:book"]}' \
  | node -e "const d = JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.access_token)")

# 2. List synthetic vehicles (200 OK)
curl -s -X POST http://localhost:8080/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fleet_list_vehicles","arguments":{"status":"READY"}}}'

# 3. Try canceling a trip (403 INSUFFICIENT_SCOPE — logged in SHA-256 provenance chain!)
curl -s -X POST http://localhost:8080/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"trip_cancel","arguments":{"tripId":"trip-seed-001","reason":"test"}}}'

# 4. Verify provenance chain integrity
curl -s http://localhost:8080/api/audit/verify
```

---

## Deploy to Google Cloud Run & Workspace MCP Checklist

See [`docs/GCP_CLOUD_RUN_AND_WORKSPACE_MCP.md`](docs/GCP_CLOUD_RUN_AND_WORKSPACE_MCP.md) for:
- One-command **Cloud Run** deployment with a dedicated non-root runtime service account + **Secret Manager**
- **February 1, 2027 Google Workspace MCP migration checklist** (Standard vs. Scaled quota planning, OAuth scoping, elicitation on external email/Drive actions)

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the OWASP Top 10 for Agentic Applications (2026) mapping.

---

## Repo Layout

```text
scopegate-mcp/
├── src/
│   ├── types.ts        # MCP, OAuth, Elicitation, Task & Provenance types
│   ├── auth.ts         # Delegated JWT verifier, audience & revocation checks
│   ├── audit.ts        # Append-only SHA-256 hash-chained provenance log
│   ├── store.ts        # Synthetic in-memory fleet/ops store (swap w/ Prisma)
│   ├── tasks.ts        # StepGuard Lite checkpointed long-horizon task engine
│   ├── tools.ts        # MCP tools & Least-Agency elicitation policy
│   ├── mcpServer.ts    # JSON-RPC 2.0 /mcp HTTP server + RFC 9728 metadata
│   └── server.ts       # Cloud Run / local entrypoint
├── tests/
│   └── scopegate.test.ts
├── docs/
│   ├── GCP_CLOUD_RUN_AND_WORKSPACE_MCP.md
│   └── THREAT_MODEL.md
├── Dockerfile
└── .github/workflows/ci.yml
```

## License
MIT — APEXXTECH GLOBAL LLC
