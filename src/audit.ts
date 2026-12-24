import crypto from "node:crypto";
import type { AuditDecision, AuthMode, ProvenanceEntry } from "./types.ts";

const GENESIS_HASH = "0".repeat(64);

function sha256(text: string): string {
  return crypto.createHash("sha256").update(text).digest("hex");
}

function stableDigest(args: Record<string, unknown> | undefined): string {
  if (!args || Object.keys(args).length === 0) return sha256("{}");
  const sorted = Object.keys(args)
    .sort()
    .reduce<Record<string, unknown>>((acc, key) => {
      const lower = key.toLowerCase();
      // Never hash/leak raw credentials or secrets into audit payloads
      acc[key] =
        lower.includes("secret") || lower.includes("token") || lower.includes("password")
          ? "[REDACTED]"
          : args[key];
      return acc;
    }, {});
  return sha256(JSON.stringify(sorted)).slice(0, 16);
}

/**
 * Append-only SHA-256 hash-chained provenance log.
 * Records who delegated -> which agent -> which tool -> decision -> args digest.
 */
export class ProvenanceLog {
  private entries: ProvenanceEntry[] = [];

  append(input: {
    authMode: AuthMode | "NONE";
    agentId: string;
    delegatedBy: string;
    taskId?: string;
    toolName: string;
    args?: Record<string, unknown>;
    decision: AuditDecision;
    reason: string;
    timestamp?: string;
  }): ProvenanceEntry {
    const seq = this.entries.length + 1;
    const prevHash = this.entries.length > 0 ? this.entries[this.entries.length - 1].entryHash : GENESIS_HASH;
    const timestamp = input.timestamp ?? new Date().toISOString();
    const argsDigest = stableDigest(input.args);

    const canonical = JSON.stringify({
      seq,
      timestamp,
      authMode: input.authMode,
      agentId: input.agentId,
      delegatedBy: input.delegatedBy,
      taskId: input.taskId ?? null,
      toolName: input.toolName,
      argsDigest,
      decision: input.decision,
      reason: input.reason,
      prevHash,
    });

    const entry: ProvenanceEntry = {
      seq,
      timestamp,
      authMode: input.authMode,
      agentId: input.agentId,
      delegatedBy: input.delegatedBy,
      ...(input.taskId ? { taskId: input.taskId } : {}),
      toolName: input.toolName,
      argsDigest,
      decision: input.decision,
      reason: input.reason,
      prevHash,
      entryHash: sha256(canonical),
    };

    this.entries.push(entry);
    return entry;
  }

  list(): ProvenanceEntry[] {
    return this.entries.map((e) => ({ ...e }));
  }

  verifyChain(): { valid: boolean; checkedCount: number; brokenAtSeq?: number } {
    let prevHash = GENESIS_HASH;
    for (const entry of this.entries) {
      if (entry.prevHash !== prevHash) {
        return { valid: false, checkedCount: entry.seq - 1, brokenAtSeq: entry.seq };
      }
      const canonical = JSON.stringify({
        seq: entry.seq,
        timestamp: entry.timestamp,
        authMode: entry.authMode,
        agentId: entry.agentId,
        delegatedBy: entry.delegatedBy,
        taskId: entry.taskId ?? null,
        toolName: entry.toolName,
        argsDigest: entry.argsDigest,
        decision: entry.decision,
        reason: entry.reason,
        prevHash: entry.prevHash,
      });
      if (sha256(canonical) !== entry.entryHash) {
        return { valid: false, checkedCount: entry.seq - 1, brokenAtSeq: entry.seq };
      }
      prevHash = entry.entryHash;
    }
    return { valid: true, checkedCount: this.entries.length };
  }

  /** Helper exclusively for unit tests to verify tamper detection. */
  __unsafeMutateForTest(index: number, patch: Partial<ProvenanceEntry>): void {
    Object.assign(this.entries[index], patch);
  }
}
