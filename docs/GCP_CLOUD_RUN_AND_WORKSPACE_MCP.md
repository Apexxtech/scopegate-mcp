# Deploying ScopeGate MCP on Google Cloud Run & Google Workspace Readiness

This guide deploys **ScopeGate MCP v0.1** cleanly to **Google Cloud Run** using Secret Manager and a least-privilege service account, and provides a practical migration checklist for **Google Workspace's February 1, 2027 MCP mandate** (requiring AI agents accessing Workspace data to use MCP rather than direct REST APIs).

---

## 1. Deploy to Google Cloud Run (Least Privilege)

### Prerequisites
- `gcloud` CLI authenticated against your Apexxtech GCP project
- Billing enabled with Cloud Run, Secret Manager, and Artifact Registry APIs enabled

```bash
export PROJECT_ID="your-gcp-project-id"
export REGION="europe-west1" # low latency to Europe / MENA / East Africa
export SERVICE="scopegate-mcp"
export SA_NAME="scopegate-runtime"

gcloud config set project "$PROJECT_ID"
gcloud services enable run.googleapis.com secretmanager.googleapis.com cloudbuild.googleapis.com
```

### Step A — Create a dedicated runtime service account (no default Compute SA!)
```bash
gcloud iam service-accounts create "$SA_NAME" \
  --display-name="ScopeGate MCP Runtime"
```

### Step B — Store `JWT_SECRET` in Secret Manager
```bash
openssl rand -hex 32 | tr -d '\n' | \
  gcloud secrets create scopegate-jwt-secret --data-file=-

gcloud secrets add-iam-policy-binding scopegate-jwt-secret \
  --member="serviceAccount:${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/secretmanager.secretAccessor"
```

### Step C — Build & deploy from source
```bash
gcloud run deploy "$SERVICE" \
  --source . \
  --region "$REGION" \
  --service-account="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --set-secrets="JWT_SECRET=scopegate-jwt-secret:latest" \
  --set-env-vars="MCP_ISSUER=https://auth.apexxtech.io,ALLOW_DEMO_TOKEN_MINT=false,DEMO_INSECURE_STATIC_KEY=false" \
  --min-instances=0 \
  --max-instances=5 \
  --no-allow-unauthenticated
```

> **Tip:** Replace `--no-allow-unauthenticated` with `--allow-unauthenticated` *only* if your MCP endpoint is intentionally public with OAuth 2.1 Bearer token enforcement inside ScopeGate (`STRICT_DELEGATED_OAUTH`). After deployment, set `MCP_AUDIENCE` to `https://<your-cloud-run-url>/mcp` so RFC 9728 discovery and audience validation match exactly.

### Step D — Swap in real persistence & JWKS for production
- Replace `src/store.ts` in-memory Maps with **Cloud SQL / Prisma Postgres** (persisting `trips`, `elicitations`, `tasks`, and `provenance_entries`).
- Swap HS256 secret verification in `src/auth.ts` for **JWKS (RS256/ES256)** verification against your OAuth 2.1 authorization server (Google Identity Platform, Auth0, WorkOS, or Keycloak).
- Export `provenance_entries` to **Cloud Logging** structured JSON sinks with retention locks for compliance audits.

---

## 2. Google Workspace MCP Readiness Checklist (Before Feb 1, 2027)

Google Cloud notified Workspace developers in November 2026 that starting **February 1, 2027**, AI agents accessing Workspace data (Gmail, Drive, Calendar) must go through **MCP** instead of direct REST APIs, with **Standard** (rate-limited free tier) and **Scaled** (metered above free daily allowances starting April 1, 2027) usage tiers.

- [ ] **Inventory every agent/script** calling Gmail, Drive, or Calendar REST APIs directly from GCP projects.
- [ ] **Check the Workspace API usage developer dashboard** to see which projects approach Standard tier quotas.
- [ ] **Switch agent tool adapters from direct REST calls to Google Workspace MCP servers** (or route them behind a single internal MCP gateway with ScopeGate-style policy checks).
- [ ] **Replace shared API keys / over-privileged service accounts** with short-lived, audience-bound OAuth 2.1 tokens carrying explicit scopes (`drive.readonly` vs. write) and user delegation (`act.sub`).
- [ ] **Gate irreversible actions** (sending external email, deleting Drive files, modifying shared Calendar invites) behind **Elicitation / human-approval prompts**.
- [ ] **Add idempotency keys & checkpoints** around multi-step Workspace tasks so rate-limit `429` retries never send duplicate emails or create duplicate docs.
- [ ] **Monitor quota & cost alerts** ahead of the April 1, 2027 Scaled-tier billing cutover.
