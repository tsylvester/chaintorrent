// Cursor adapter of the scope guard: `beforeReadFile` and `preToolUse` (Write, Delete, Grep).
// Translates Cursor hook input and output only; the engine is .agent/scope-guard/engine.mts.
// Branch contract: ./interaction.spec.md. Runs under Node 22.18+ (native type stripping).

import process from "node:process";
import {
  ALLOW,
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

export interface ResponseBody {
  permission: "allow" | "deny";
  user_message?: string;
  agent_message?: string;
}

// Cursor documents no tool_input shape for Write, Delete, or Grep; these keys are tried in order,
// and a write that names none of them is denied (fail closed).
const PATH_KEYS: readonly string[] = ["file_path", "path", "target_file", "target_directory", "directory"];

export function toolInputOf(record: Record<string, unknown>): Record<string, unknown> {
  const raw = record.tool_input;
  if (isPlainObject(raw)) return raw;
  if (typeof raw === "string") return parseRecord(raw) ?? {};
  return {};
}

export function pathIn(input: Record<string, unknown>): string | null {
  for (const key of PATH_KEYS) {
    const value = input[key];
    if (typeof value === "string" && value.trim() !== "") return value;
  }
  return null;
}

export function classify(record: Record<string, unknown>): Call {
  if (record.hook_event_name === "beforeReadFile") {
    return { kind: "read", label: "Read", target: typeof record.file_path === "string" ? record.file_path : null };
  }
  const tool = typeof record.tool_name === "string" ? record.tool_name : "";
  if (tool === "Write" || tool === "Delete") return { kind: "write", label: tool, target: pathIn(toolInputOf(record)) };
  if (tool === "Grep") return { kind: "read", label: tool, target: pathIn(toolInputOf(record)) };
  return { kind: "other", label: tool, target: null };
}

export function projectDirOf(record: Record<string, unknown>, env: Env): string {
  const cursorDir = env.CURSOR_PROJECT_DIR;
  if (cursorDir !== undefined && cursorDir !== "") return cursorDir;
  const claudeDir = env.CLAUDE_PROJECT_DIR;
  if (claudeDir !== undefined && claudeDir !== "") return claudeDir;
  const roots = record.workspace_roots;
  if (Array.isArray(roots) && typeof roots[0] === "string") return roots[0];
  return typeof record.cwd === "string" ? record.cwd : "";
}

export function responseBody(event: string, decision: Decision): ResponseBody {
  if (decision.allowed) return { permission: "allow" };
  const message = denialMessage(decision.reason);
  if (event === "beforeReadFile") return { permission: "deny", user_message: message };
  return { permission: "deny", user_message: message, agent_message: message };
}

// Cursor carries no role into its tool hooks; the role is the session's AGENT_ROLE
// (.agent/scope-guard/README.md, "Environment contract").
export function evaluate(
  raw: string,
  env: Env,
  readPolicyText: PolicyReader,
  readSettingsText: SettingsReader,
  platform: string,
): ResponseBody {
  const role = roleOf(env.AGENT_ROLE);
  if (role === null) return responseBody("", ALLOW); // the root session, where the orchestrator runs
  const record = parseRecord(raw);
  if (record === null || typeof record.hook_event_name !== "string") {
    return responseBody("", { allowed: false, reason: "the hook input could not be read" });
  }
  const event = record.hook_event_name;
  const projectDir = projectDirOf(record, env);
  if (projectDir === "") return responseBody(event, { allowed: false, reason: "the project directory is unknown" });
  const call = classify(record);
  return responseBody(event, decideCall(role, projectDir, call, readPolicyText, readSettingsText, platform));
}

async function main(): Promise<void> {
  const body = evaluate(await readStdin(), process.env, readPolicyFile, readSettingsFile, process.platform);
  process.stdout.write(JSON.stringify(body));
  process.exit(0);
}

if (isEntry(import.meta)) main();
