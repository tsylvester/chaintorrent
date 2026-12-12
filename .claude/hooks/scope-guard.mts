// Claude Code adapter of the scope guard: a `PreToolUse` hook for orchestrated runs.
// Translates Claude Code hook input and output only; the engine is .agent/scope-guard/engine.mts.
// Branch contract: ./scope-guard.interaction.spec.md. Runs under Node 22.18+ (native type stripping).

import process from "node:process";
import {
  decideCall,
  denialMessage,
  isEntry,
  isPlainObject,
  parseRecord,
  readPolicyFile,
  readSettingsFile,
  readStdin,
  roleOf,
} from "../../.agent/scope-guard/engine.mts";
import type { Call, Decision, Env, PolicyReader, SettingsReader } from "../../.agent/scope-guard/engine.mts";

export interface HookResponse {
  hookSpecificOutput: {
    hookEventName: "PreToolUse";
    permissionDecision: "deny";
    permissionDecisionReason: string;
  };
}

const READ_TOOLS: ReadonlySet<string> = new Set(["Read", "Grep", "Glob"]);
const WRITE_TOOLS: ReadonlySet<string> = new Set(["Write", "Edit", "MultiEdit", "NotebookEdit"]);

// GitHub Copilot names a write tool's target in `path`, after Claude Code's `file_path` and `notebook_path`.
const WRITE_KEYS: readonly string[] = ["file_path", "notebook_path", "path"];
const READ_KEYS: readonly string[] = ["file_path", "notebook_path"];
const OTHER_KEYS: readonly string[] = ["path"];

export function targetOf(tool: string, input: Record<string, unknown>): string | null {
  let keys = OTHER_KEYS;
  if (WRITE_TOOLS.has(tool)) keys = WRITE_KEYS;
  else if (tool === "Read") keys = READ_KEYS;
  for (const key of keys) {
    const value = input[key];
    if (typeof value === "string" && value.trim() !== "") return value;
  }
  return null;
}

export function classify(record: Record<string, unknown>): Call {
  const tool = typeof record.tool_name === "string" ? record.tool_name : "";
  const input = isPlainObject(record.tool_input) ? record.tool_input : {};
  if (WRITE_TOOLS.has(tool)) return { kind: "write", label: tool, target: targetOf(tool, input) };
  if (READ_TOOLS.has(tool)) return { kind: "read", label: tool, target: targetOf(tool, input) };
  return { kind: "other", label: tool, target: null };
}

export function projectDirOf(record: Record<string, unknown>, env: Env): string {
  const claudeDir = env.CLAUDE_PROJECT_DIR;
  if (claudeDir !== undefined && claudeDir !== "") return claudeDir;
  return typeof record.cwd === "string" ? record.cwd : "";
}

export function responseBody(decision: Decision): HookResponse | null {
  if (decision.allowed) return null;
  return {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: denialMessage(decision.reason),
    },
  };
}

// The role is the hook input's `agent_type` (.agent/scope-guard/README.md, "Environment contract").
export function evaluate(
  raw: string,
  env: Env,
  readPolicyText: PolicyReader,
  readSettingsText: SettingsReader,
  platform: string,
): HookResponse | null {
  const record = parseRecord(raw);
  if (record === null) return null; // unreadable input carries no role: no decision
  const role = roleOf(record.agent_type);
  if (role === null) return null; // the root session, where the orchestrator runs: no decision
  const projectDir = projectDirOf(record, env);
  if (projectDir === "") return responseBody({ allowed: false, reason: "the project directory is unknown" });
  return responseBody(decideCall(role, projectDir, classify(record), readPolicyText, readSettingsText, platform));
}

async function main(): Promise<void> {
  const body = evaluate(await readStdin(), process.env, readPolicyFile, readSettingsFile, process.platform);
  if (body !== null) process.stdout.write(JSON.stringify(body));
  process.exit(0);
}

if (isEntry(import.meta)) main();
