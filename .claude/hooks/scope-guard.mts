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
import type { Call, CallKind, Decision, Env, PolicyReader, SettingsReader } from "../../.agent/scope-guard/engine.mts";

export interface HookResponse {
  hookSpecificOutput: {
    hookEventName: "PreToolUse";
    permissionDecision: "deny";
    permissionDecisionReason: string;
  };
}

const READ_TOOLS: ReadonlySet<string> = new Set(["Read", "Grep", "Glob"]);
const WRITE_TOOLS: ReadonlySet<string> = new Set(["Write", "Edit", "MultiEdit", "NotebookEdit"]);

// GitHub Copilot reports its tools under the Claude names but keeps its own input shape: a file tool
// (`view`, `edit`, `create`) names its target in `path`, after Claude Code's `file_path` and `notebook_path`,
// and a search tool (`grep`, `glob`) names its targets in `paths`, a string or an array, after Claude Code's `path`.
const FILE_KEYS: readonly string[] = ["file_path", "notebook_path", "path"];
const SEARCH_KEYS: readonly string[] = ["path", "paths"];

function nonBlank(value: unknown): string[] {
  const entries = Array.isArray(value) ? value : [value];
  return entries.filter((entry): entry is string => typeof entry === "string" && entry.trim() !== "");
}

// Every path the first key naming one holds; empty when no key names a path.
export function targetsOf(tool: string, input: Record<string, unknown>): string[] {
  const keys = WRITE_TOOLS.has(tool) || tool === "Read" ? FILE_KEYS : SEARCH_KEYS;
  for (const key of keys) {
    const found = nonBlank(input[key]);
    if (found.length > 0) return found;
  }
  return [];
}

// One call per named path; a read or write naming none is one call with no target.
export function classify(record: Record<string, unknown>): Call[] {
  const tool = typeof record.tool_name === "string" ? record.tool_name : "";
  const input = isPlainObject(record.tool_input) ? record.tool_input : {};
  let kind: CallKind = "other";
  if (WRITE_TOOLS.has(tool)) kind = "write";
  else if (READ_TOOLS.has(tool)) kind = "read";
  if (kind === "other") return [{ kind, label: tool, target: null }];
  const targets = targetsOf(tool, input);
  if (targets.length === 0) return [{ kind, label: tool, target: null }];
  return targets.map((target) => ({ kind, label: tool, target }));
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
  for (const call of classify(record)) {
    const decision = decideCall(role, projectDir, call, readPolicyText, readSettingsText, platform);
    if (!decision.allowed) return responseBody(decision);
  }
  return null;
}

async function main(): Promise<void> {
  const body = evaluate(await readStdin(), process.env, readPolicyFile, readSettingsFile, process.platform);
  if (body !== null) process.stdout.write(JSON.stringify(body));
  process.exit(0);
}

if (isEntry(import.meta)) main();
