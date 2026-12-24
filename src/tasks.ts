import crypto from "node:crypto";
import type { ProvenanceLog } from "./audit.ts";
import type { SyntheticOpsStore } from "./store.ts";
import type { AgentTask, VerifiedPrincipal } from "./types.ts";

interface StepDefinition {
  stepNumber: number;
  name: string;
  execute: (task: AgentTask, store: SyntheticOpsStore) => { summary: string; output: Record<string, unknown> };
}

const DISPATCH_WORKFLOW_STEPS: StepDefinition[] = [
  {
    stepNumber: 1,
    name: "validate_vehicle_readiness",
    execute: (task, store) => {
      const vehicleId = String(task.params.vehicleId);
      const vehicle = store.vehicles.get(vehicleId);
      if (!vehicle) throw new Error(`Vehicle '${vehicleId}' not found.`);
      if (vehicle.status !== "READY") throw new Error(`Vehicle '${vehicle.code}' is ${vehicle.status}.`);
      return {
        summary: `S1 OK: ${vehicle.code} READY at ${vehicle.location}`,
        output: { vehicleId: vehicle.id, vehicleCode: vehicle.code },
      };
    },
  },
  {
    stepNumber: 2,
    name: "verify_driver_availability",
    execute: (task, store) => {
      const driverId = String(task.params.driverId);
      const driver = store.drivers.get(driverId);
      if (!driver) throw new Error(`Driver '${driverId}' not found.`);
      if (!driver.available) throw new Error(`Driver '${driver.name}' unavailable.`);
      return {
        summary: `S2 OK: ${driver.name} available`,
        output: { driverId: driver.id, driverName: driver.name },
      };
    },
  },
  {
    stepNumber: 3,
    name: "book_trip_idempotent",
    execute: (task, store) => {
      const idempotencyKey = `${task.taskId}:step:3:book_trip`;
      const { trip, duplicate } = store.bookTrip({
        vehicleId: String(task.params.vehicleId),
        route: String(task.params.route),
        idempotencyKey,
        agentId: task.requestedByAgent,
        delegatedBy: task.delegatedBy,
      });
      return {
        summary: `S3 OK: trip=${trip.id} booked (duplicate=${duplicate})`,
        output: { tripId: trip.id, duplicate },
      };
    },
  },
  {
    stepNumber: 4,
    name: "assign_driver_to_trip",
    execute: (task, store) => {
      const step3Out = store.stepResults.get(`${task.taskId}:step:3`);
      const tripId = String(step3Out?.tripId ?? "");
      if (!tripId) throw new Error("Missing checkpoint output from Step 3 (tripId).");
      const trip = store.assignDriver(tripId, String(task.params.driverId));
      return {
        summary: `S4 OK: driver=${trip.driverId} assigned to ${trip.id}`,
        output: { tripId: trip.id, driverId: trip.driverId, status: trip.status },
      };
    },
  },
  {
    stepNumber: 5,
    name: "seal_dispatch_manifest",
    execute: (task) => {
      const digest = crypto
        .createHash("sha256")
        .update(`${task.taskId}:${task.contextDigest.join("|")}`)
        .digest("hex")
        .slice(0, 12);
      return {
        summary: `S5 OK: manifest sealed digest=${digest}`,
        output: { manifestDigest: digest, sealedAt: new Date().toISOString() },
      };
    },
  },
];

/**
 * StepGuard Lite: checkpointed, idempotent multi-step runner with context compaction.
 * Prevents duplicate writes when a long-horizon agent disconnects mid-workflow and resumes.
 */
export function startDispatchWorkflow(
  store: SyntheticOpsStore,
  audit: ProvenanceLog,
  principal: VerifiedPrincipal,
  params: {
    vehicleId: string;
    driverId: string;
    route: string;
    /** Optional fault injection step (1-5) for testing crash & resume safely. */
    failAtStep?: number;
  }
): AgentTask {
  const now = new Date().toISOString();
  const task: AgentTask = {
    taskId: `task-${crypto.randomUUID().slice(0, 8)}`,
    name: "dispatch_corridor_workflow",
    status: "RUNNING",
    currentStep: 0,
    totalSteps: DISPATCH_WORKFLOW_STEPS.length,
    contextDigest: [],
    params: {
      vehicleId: params.vehicleId,
      driverId: params.driverId,
      route: params.route,
    },
    checkpoints: [],
    requestedByAgent: principal.agentId,
    delegatedBy: principal.delegatedBy,
    createdAt: now,
    updatedAt: now,
  };
  store.tasks.set(task.taskId, task);

  return runFromNextStep(task, store, audit, principal, params.failAtStep);
}

export function resumeDispatchWorkflow(
  taskId: string,
  store: SyntheticOpsStore,
  audit: ProvenanceLog,
  principal: VerifiedPrincipal
): AgentTask {
  const task = store.tasks.get(taskId);
  if (!task) throw new Error(`Task '${taskId}' not found.`);
  if (task.status === "COMPLETED") return task;

  audit.append({
    authMode: principal.authMode,
    agentId: principal.agentId,
    delegatedBy: principal.delegatedBy,
    taskId: task.taskId,
    toolName: "tasks/resume",
    args: { taskId, resumeFromStep: task.currentStep + 1 },
    decision: "TASK_RESUMED",
    reason: `Resuming from checkpoint after Step ${task.currentStep}.`,
  });

  task.status = "RUNNING";
  // Do not re-inject failAtStep on resume
  return runFromNextStep(task, store, audit, principal, undefined);
}

function runFromNextStep(
  task: AgentTask,
  store: SyntheticOpsStore,
  audit: ProvenanceLog,
  principal: VerifiedPrincipal,
  failAtStep: number | undefined
): AgentTask {
  for (const step of DISPATCH_WORKFLOW_STEPS) {
    if (step.stepNumber <= task.currentStep) continue; // already checkpointed — skip!

    const stepKey = `${task.taskId}:step:${step.stepNumber}`;
    if (failAtStep === step.stepNumber) {
      const errMsg = `Simulated transient disconnect at Step ${step.stepNumber} (${step.name}).`;
      task.checkpoints.push({
        stepNumber: step.stepNumber,
        name: step.name,
        idempotencyKey: stepKey,
        status: "FAILED",
        summary: `S${step.stepNumber} FAILED: transient network drop`,
        error: errMsg,
        timestamp: new Date().toISOString(),
      });
      task.status = "FAILED_RETRYABLE";
      task.updatedAt = new Date().toISOString();
      audit.append({
        authMode: principal.authMode,
        agentId: principal.agentId,
        delegatedBy: principal.delegatedBy,
        taskId: task.taskId,
        toolName: `workflow:${step.name}`,
        args: { stepNumber: step.stepNumber },
        decision: "TASK_FAILED",
        reason: errMsg,
      });
      return task;
    }

    try {
      const { summary, output } = step.execute(task, store);
      store.stepResults.set(stepKey, output);
      task.currentStep = step.stepNumber;
      task.contextDigest.push(summary); // compacted context — omits raw verbose payloads
      task.checkpoints.push({
        stepNumber: step.stepNumber,
        name: step.name,
        idempotencyKey: stepKey,
        status: "COMPLETED",
        summary,
        output,
        timestamp: new Date().toISOString(),
      });
      task.updatedAt = new Date().toISOString();

      audit.append({
        authMode: principal.authMode,
        agentId: principal.agentId,
        delegatedBy: principal.delegatedBy,
        taskId: task.taskId,
        toolName: `workflow:${step.name}`,
        args: { stepNumber: step.stepNumber, idempotencyKey: stepKey },
        decision: "TASK_CHECKPOINT",
        reason: summary,
      });
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      task.checkpoints.push({
        stepNumber: step.stepNumber,
        name: step.name,
        idempotencyKey: stepKey,
        status: "FAILED",
        summary: `S${step.stepNumber} FAILED: ${errMsg}`,
        error: errMsg,
        timestamp: new Date().toISOString(),
      });
      task.status = "FAILED_RETRYABLE";
      task.updatedAt = new Date().toISOString();
      audit.append({
        authMode: principal.authMode,
        agentId: principal.agentId,
        delegatedBy: principal.delegatedBy,
        taskId: task.taskId,
        toolName: `workflow:${step.name}`,
        args: { stepNumber: step.stepNumber },
        decision: "TASK_FAILED",
        reason: errMsg,
      });
      return task;
    }
  }

  task.status = "COMPLETED";
  task.updatedAt = new Date().toISOString();
  return task;
}
