import crypto from "node:crypto";
import type { ProvenanceLog } from "./audit.ts";
import type { SyntheticOpsStore } from "./store.ts";
import { startDispatchWorkflow } from "./tasks.ts";
import type { ElicitationRequest, RiskLevel, Scope, VerifiedPrincipal } from "./types.ts";

export interface ToolSpec {
  name: string;
  description: string;
  requiredScope: Scope;
  riskLevel: RiskLevel;
  requiresElicitation: boolean;
  requiredApproverRole?: "FLEET_SUPERVISOR" | "OPS_HEAD";
  inputSchema: Record<string, unknown>;
}

export const TOOL_REGISTRY: ToolSpec[] = [
  {
    name: "fleet_list_vehicles",
    description: "Read-only listing of synthetic fleet vehicles and current readiness status.",
    requiredScope: "fleet:read",
    riskLevel: "LOW",
    requiresElicitation: false,
    inputSchema: {
      type: "object",
      properties: {
        status: { type: "string", enum: ["READY", "ON_TRIP", "GROUNDED"] },
      },
    },
  },
  {
    name: "trip_book",
    description: "Book a synthetic dispatch trip on a READY vehicle. Supports idempotencyKey to prevent double-booking.",
    requiredScope: "trip:book",
    riskLevel: "MEDIUM",
    requiresElicitation: false,
    inputSchema: {
      type: "object",
      required: ["vehicleId", "route"],
      properties: {
        vehicleId: { type: "string" },
        route: { type: "string" },
        idempotencyKey: { type: "string" },
      },
    },
  },
  {
    name: "trip_assign_driver",
    description: "Assign an available synthetic driver to an existing booked trip.",
    requiredScope: "trip:assign",
    riskLevel: "MEDIUM",
    requiresElicitation: false,
    inputSchema: {
      type: "object",
      required: ["tripId", "driverId"],
      properties: {
        tripId: { type: "string" },
        driverId: { type: "string" },
      },
    },
  },
  {
    name: "trip_cancel",
    description: "Destructive action: cancel a trip and release vehicle/driver. Enforces MCP Elicitation human approval.",
    requiredScope: "trip:cancel",
    riskLevel: "HIGH",
    requiresElicitation: true,
    requiredApproverRole: "FLEET_SUPERVISOR",
    inputSchema: {
      type: "object",
      required: ["tripId", "reason"],
      properties: {
        tripId: { type: "string" },
        reason: { type: "string" },
      },
    },
  },
  {
    name: "vehicle_ground",
    description: "Destructive ops action: mark a vehicle GROUNDED for safety/maintenance. Enforces MCP Elicitation human approval.",
    requiredScope: "vehicle:ground",
    riskLevel: "HIGH",
    requiresElicitation: true,
    requiredApproverRole: "OPS_HEAD",
    inputSchema: {
      type: "object",
      required: ["vehicleId", "reason"],
      properties: {
        vehicleId: { type: "string" },
        reason: { type: "string" },
      },
    },
  },
  {
    name: "dispatch_workflow_run",
    description: "StepGuard Lite: execute a 5-step checkpointed, idempotent dispatch workflow as an MCP Task.",
    requiredScope: "trip:book",
    riskLevel: "MEDIUM",
    requiresElicitation: false,
    inputSchema: {
      type: "object",
      required: ["vehicleId", "driverId", "route"],
      properties: {
        vehicleId: { type: "string" },
        driverId: { type: "string" },
        route: { type: "string" },
        failAtStep: { type: "number", minimum: 1, maximum: 5 },
      },
    },
  },
];

export function getToolSpec(name: string): ToolSpec | undefined {
  return TOOL_REGISTRY.find((t) => t.name === name);
}

const ROLE_RANK: Record<string, number> = {
  UNKNOWN: 0,
  OPERATOR: 1,
  FLEET_SUPERVISOR: 2,
  OPS_HEAD: 3,
};

export function executeToolDirect(
  toolName: string,
  args: Record<string, unknown>,
  store: SyntheticOpsStore,
  principal: VerifiedPrincipal
): { payload: unknown; duplicate?: boolean } {
  switch (toolName) {
    case "fleet_list_vehicles": {
      const status = typeof args.status === "string" ? args.status : undefined;
      const list = [...store.vehicles.values()].filter((v) => !status || v.status === status);
      return { payload: { vehicles: list, count: list.length } };
    }
    case "trip_book": {
      const { trip, duplicate } = store.bookTrip({
        vehicleId: String(args.vehicleId ?? ""),
        route: String(args.route ?? ""),
        idempotencyKey: typeof args.idempotencyKey === "string" ? args.idempotencyKey : undefined,
        agentId: principal.agentId,
        delegatedBy: principal.delegatedBy,
      });
      return { payload: { trip, duplicate }, duplicate };
    }
    case "trip_assign_driver": {
      const trip = store.assignDriver(String(args.tripId ?? ""), String(args.driverId ?? ""));
      return { payload: { trip } };
    }
    case "trip_cancel": {
      const trip = store.cancelTrip(String(args.tripId ?? ""));
      return { payload: { trip, cancelledReason: String(args.reason ?? "") } };
    }
    case "vehicle_ground": {
      const vehicle = store.groundVehicle(String(args.vehicleId ?? ""), String(args.reason ?? ""));
      return { payload: { vehicle, groundedReason: String(args.reason ?? "") } };
    }
    default:
      throw new Error(`Unsupported tool execution: ${toolName}`);
  }
}

export function handleToolCall(
  toolName: string,
  args: Record<string, unknown>,
  principal: VerifiedPrincipal,
  store: SyntheticOpsStore,
  audit: ProvenanceLog
): { status: "OK" | "ELICITATION_REQUIRED" | "DENIED_SCOPE"; body: Record<string, unknown> } {
  const spec = getToolSpec(toolName);
  if (!spec) {
    throw new Error(`Unknown tool '${toolName}'.`);
  }

  // Flag insecure static API key usage explicitly in provenance log
  if (principal.authMode === "STATIC_API_KEY") {
    audit.append({
      authMode: "STATIC_API_KEY",
      agentId: principal.agentId,
      delegatedBy: principal.delegatedBy,
      toolName,
      args,
      decision: "RISK_STATIC_KEY_USED",
      reason: "Warning: request used a static shared API key with no per-agent identity or delegation.",
    });
  }

  // 1. Scope enforcement (Least Privilege)
  if (!principal.scopes.has(spec.requiredScope)) {
    const reason = `Missing required scope '${spec.requiredScope}' for tool '${toolName}'.`;
    audit.append({
      authMode: principal.authMode,
      agentId: principal.agentId,
      delegatedBy: principal.delegatedBy,
      toolName,
      args,
      decision: "DENIED_SCOPE",
      reason,
    });
    return {
      status: "DENIED_SCOPE",
      body: {
        error: "INSUFFICIENT_SCOPE",
        requiredScope: spec.requiredScope,
        toolName,
        message: reason,
      },
    };
  }

  // 2. StepGuard Lite async task launcher
  if (toolName === "dispatch_workflow_run") {
    const task = startDispatchWorkflow(store, audit, principal, {
      vehicleId: String(args.vehicleId ?? ""),
      driverId: String(args.driverId ?? ""),
      route: String(args.route ?? ""),
      failAtStep: typeof args.failAtStep === "number" ? args.failAtStep : undefined,
    });
    return {
      status: "OK",
      body: {
        content: [{ type: "text", text: JSON.stringify(task) }],
        structuredContent: task,
      },
    };
  }

  // 3. Human-in-the-loop MCP Elicitation gate (Least Agency)
  // Even with a valid scoped token, HIGH-risk actions pause in DELEGATED_OAUTH mode.
  if (spec.requiresElicitation && principal.authMode === "DELEGATED_OAUTH") {
    const elicitationId = `elic-${crypto.randomUUID().slice(0, 8)}`;
    const req: ElicitationRequest = {
      elicitationId,
      nonce: crypto.randomBytes(12).toString("hex"),
      toolName,
      args,
      reason: String(args.reason ?? "High-risk action requires explicit human confirmation."),
      requiredApproverRole: spec.requiredApproverRole ?? "FLEET_SUPERVISOR",
      requestedByAgent: principal.agentId,
      delegatedBy: principal.delegatedBy,
      status: "PENDING",
      createdAt: new Date().toISOString(),
    };
    store.elicitations.set(elicitationId, req);

    audit.append({
      authMode: principal.authMode,
      agentId: principal.agentId,
      delegatedBy: principal.delegatedBy,
      toolName,
      args,
      decision: "ELICITATION_REQUIRED",
      reason: `Paused for ${req.requiredApproverRole} approval (${elicitationId}).`,
    });

    return {
      status: "ELICITATION_REQUIRED",
      body: {
        status: "ELICITATION_REQUIRED",
        elicitation: {
          elicitationId: req.elicitationId,
          nonce: req.nonce,
          toolName: req.toolName,
          args: req.args,
          requiredApproverRole: req.requiredApproverRole,
          message: `Action '${toolName}' paused under Least Agency policy. Human role ${req.requiredApproverRole} must approve.`,
        },
      },
    };
  }

  // 4. Execute tool
  const { payload, duplicate } = executeToolDirect(toolName, args, store, principal);
  audit.append({
    authMode: principal.authMode,
    agentId: principal.agentId,
    delegatedBy: principal.delegatedBy,
    toolName,
    args,
    decision: duplicate ? "DUPLICATE_IDEMPOTENT" : "ALLOWED",
    reason: duplicate
      ? "Duplicate idempotencyKey detected — returned cached trip with zero double-write."
      : `Tool '${toolName}' executed successfully.`,
  });

  return {
    status: "OK",
    body: {
      content: [{ type: "text", text: JSON.stringify(payload) }],
      structuredContent: payload,
    },
  };
}

export function handleElicitationResponse(
  params: {
    elicitationId: string;
    nonce: string;
    approve: boolean;
    note?: string;
  },
  approver: VerifiedPrincipal,
  store: SyntheticOpsStore,
  audit: ProvenanceLog
): Record<string, unknown> {
  const req = store.elicitations.get(params.elicitationId);
  if (!req) throw new Error(`Elicitation '${params.elicitationId}' not found.`);
  if (req.status !== "PENDING") {
    throw new Error(`Elicitation '${params.elicitationId}' is already ${req.status}.`);
  }
  if (req.nonce !== params.nonce) {
    throw new Error("Invalid elicitation nonce.");
  }

  const approverRank = ROLE_RANK[approver.delegatorRole] ?? 0;
  const requiredRank = ROLE_RANK[req.requiredApproverRole] ?? 99;
  if (approverRank < requiredRank) {
    audit.append({
      authMode: approver.authMode,
      agentId: approver.agentId,
      delegatedBy: approver.delegatedBy,
      toolName: req.toolName,
      args: { elicitationId: req.elicitationId, role: approver.delegatorRole },
      decision: "DENIED_SCOPE",
      reason: `Approver role '${approver.delegatorRole}' is below required '${req.requiredApproverRole}'.`,
    });
    throw new Error(`Role '${approver.delegatorRole}' cannot approve; requires '${req.requiredApproverRole}'.`);
  }

  req.decidedAt = new Date().toISOString();
  req.decidedBy = approver.delegatedBy;
  req.decisionNote = params.note ?? "";

  if (!params.approve) {
    req.status = "DENIED";
    audit.append({
      authMode: approver.authMode,
      agentId: req.requestedByAgent,
      delegatedBy: approver.delegatedBy,
      toolName: req.toolName,
      args: { elicitationId: req.elicitationId, note: req.decisionNote },
      decision: "ELICITATION_DENIED",
      reason: `Human reviewer ${approver.delegatedBy} denied '${req.toolName}'.`,
    });
    return { status: "DENIED", elicitation: req };
  }

  const { payload } = executeToolDirect(req.toolName, req.args, store, approver);
  req.status = "APPROVED";
  req.result = payload;
  audit.append({
    authMode: approver.authMode,
    agentId: req.requestedByAgent,
    delegatedBy: approver.delegatedBy,
    toolName: req.toolName,
    args: { elicitationId: req.elicitationId, note: req.decisionNote },
    decision: "ELICITATION_APPROVED",
    reason: `Human reviewer ${approver.delegatedBy} (${approver.delegatorRole}) approved '${req.toolName}'.`,
  });
  return { status: "APPROVED", elicitation: req, structuredContent: payload };
}
