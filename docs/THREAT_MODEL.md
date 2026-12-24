# Threat Model — Mapping ScopeGate MCP to OWASP Agentic Top 10 (2026)

ScopeGate MCP v0.1 is built specifically around the gap observed in real-world MCP security scans (where static API keys dominate open-source MCP servers and OAuth adoption lags behind protocol adoption).

| OWASP Agentic Risk | Threat Scenario | ScopeGate Control |
| :--- | :--- | :--- |
| **ASI01 — Agent Goal Hijack** | Prompt injection hidden inside a dispatch note tries to trigger `trip_cancel` or `vehicle_ground`. | Even if the model is persuaded to call a destructive tool, **scope checks + MCP Elicitation** prevent silent execution without human sign-off. |
| **ASI02 — Tool Misuse & Exploitation** | Valid agent loops or misuses `trip_book` repeatedly on retry, double-booking vehicles. | `trip_book` and **StepGuard Lite** require `idempotencyKey` and step checkpoints so retries return cached results with zero duplicate writes. |
| **ASI03 — Identity & Privilege Abuse** | Shared static API key gives every agent full admin rights and hides who actually delegated the request; or Token A for Server A is replayed on Server B (*confused deputy*). | Static keys are **disabled by default**. Delegated JWTs require dedicated agent `sub`, RFC 8693 `act.sub` human delegator, strict `aud` audience match, short `exp` (15m default), `jti` revocation check, and per-tool `scope`. |
| **ASI06 — Memory & Context Poisoning** | Verbose raw tool outputs bloat or pollute long-running workflow state across disconnects. | **StepGuard Lite** keeps a compact, deterministic `contextDigest` summary per checkpointed step rather than carrying raw untrusted dumps forward. |
| **ASI08 — Cascading Failures** | Mid-run transient disconnect leaves a multi-step booking half-finished and corrupts state on blind restart. | Durable step checkpoints + `tasks/resume` skip completed steps and replay safely without duplicating Step 3 side effects. |
| **ASI09 — Human-Agent Trust Exploitation** | Persuasive agent asks an operator to blindly click "Approve" with no audit trail or role gate. | `elicitation/respond` binds approvals to a one-time `nonce`, enforces `requiredApproverRole` (`FLEET_SUPERVISOR` / `OPS_HEAD`), blocks operator self-approval, and seals every decision into a SHA-256 hash-chained log. |

## What v0.1 Does *Not* Claim to Solve Yet
- **Prompt-injection filtering / content sanitization** on untrusted external strings (layer this upstream alongside ScopeGate).
- **Persistent distributed state / HA locking** (swap in-memory `SyntheticOpsStore` for Postgres transactions + row locks in production).
- **External IdP / JWKS rotation & mTLS** (plug your Google Identity Platform, Auth0, or WorkOS JWKS verifier into `src/auth.ts`).
