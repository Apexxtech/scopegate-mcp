export type Scope =
  | "fleet:read"
  | "trip:book"
  | "trip:assign"
  | "trip:cancel"
  | "vehicle:ground"
  | "audit:read";

export type RiskLevel = "LOW" | "MEDIUM" | "HIGH";

export type AuthMode = "DELEGATED_OAUTH" | "STATIC_API_KEY";

export interface DelegatedActor {
  /** Human or upstream caller delegating authority to the agent (RFC 8693 `act`). */
  sub: string;
  role?: "OPERATOR" | "FLEET_SUPERVISOR" | "OPS_HEAD";
}

export interface AgentTokenClaims {
  /** Agent identity (e.g. "agent:dispatch-assistant-01"). */
  sub: string;
  iss: string;
  aud: string;
  iat: number;
  exp: number;
  jti: string;
  /** Space-delimited scopes converted to array at verification time. */
  scope: string;
  /** RFC 8693 delegation claim identifying who authorized this agent. */
  act: DelegatedActor;
}

export interface VerifiedPrincipal {
  authMode: AuthMode;
  agentId: string;
  delegatedBy: string;
  delegatorRole: string;
  audience: string;
  tokenId: string;
  scopes: Set<Scope>;
}

export type AuditDecision =
  | "ALLOWED"
  | "DENIED_AUTH"
  | "DENIED_AUDIENCE"
  | "DENIED_SCOPE"
  | "DENIED_REVOKED"
  | "ELICITATION_REQUIRED"
  | "ELICITATION_APPROVED"
  | "ELICITATION_DENIED"
  | "DUPLICATE_IDEMPOTENT"
  | "TASK_CHECKPOINT"
  | "TASK_FAILED"
  | "TASK_RESUMED"
  | "RISK_STATIC_KEY_USED";

export interface ProvenanceEntry {
  seq: number;
  timestamp: string;
  authMode: AuthMode | "NONE";
  agentId: string;
  delegatedBy: string;
  taskId?: string;
  toolName: string;
  argsDigest: string;
  decision: AuditDecision;
  reason: string;
  prevHash: string;
  entryHash: string;
}

export interface Vehicle {
  id: string;
  code: string;
  type: "TRUCK" | "PICKUP" | "VAN";
  status: "READY" | "ON_TRIP" | "GROUNDED";
  location: string;
}

export interface Driver {
  id: string;
  name: string;
  available: boolean;
}

export interface Trip {
  id: string;
  vehicleId: string;
  driverId: string | null;
  route: string;
  status: "BOOKED" | "ASSIGNED" | "CANCELLED";
  idempotencyKey?: string;
  createdAt: string;
  createdByAgent: string;
  delegatedBy: string;
}

export interface ElicitationRequest {
  elicitationId: string;
  nonce: string;
  toolName: string;
  args: Record<string, unknown>;
  reason: string;
  requiredApproverRole: "FLEET_SUPERVISOR" | "OPS_HEAD";
  requestedByAgent: string;
  delegatedBy: string;
  status: "PENDING" | "APPROVED" | "DENIED";
  createdAt: string;
  decidedAt?: string;
  decidedBy?: string;
  decisionNote?: string;
  result?: unknown;
}

export interface TaskStepCheckpoint {
  stepNumber: number;
  name: string;
  idempotencyKey: string;
  status: "COMPLETED" | "FAILED";
  summary: string;
  output?: Record<string, unknown>;
  error?: string;
  timestamp: string;
}

export interface AgentTask {
  taskId: string;
  name: string;
  status: "RUNNING" | "FAILED_RETRYABLE" | "COMPLETED";
  currentStep: number;
  totalSteps: number;
  contextDigest: string[];
  params: Record<string, unknown>;
  checkpoints: TaskStepCheckpoint[];
  requestedByAgent: string;
  delegatedBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}
