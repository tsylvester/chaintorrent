// Claude Code adapter of the terminal guard: a `PreToolUse` hook on Bash and PowerShell.
// Translates Claude Code hook input and output only; the engine is .agent/terminal-guard/engine.mts.
// Branch contract: ./interaction.spec.md. Setup and limits: ./README.md. Registered in .claude/settings.json.
// Runs under Node 22.18+ (native type stripping); `.mts` makes it an ES module whatever package.json is nearby.

import process from "node:process";
import {
  DENIAL,
  decide,
  isEntry,
  isPlainObject,
  parseAllowlist,
  parseRecord,
  parseWorktreeRoot,
  readAllowlistFile,
  readSettingsFile,
  readStdin,
  roleOf,
} from "../../.agent/terminal-guard/engine.mts";

export interface Outcome {
  exitCode: 0 | 2;
  stdout: string;
  stderr: string;
}

export function commandOf(record: Record<string, unknown>): string {
  const input = record.tool_input;
  if (!isPlainObject(input)) return "";
  return typeof input.command === "string" ? input.command : "";
}

// A permitted command exits 0 with no output: no opinion, so Claude Code's own permission flow applies.
// A denied command carries both deny signals, the exit code 2 with the reason on stderr and the
// PreToolUse deny on stdout; no combination of them yields an allow.
export function outcomeOf(allowed: boolean): Outcome {
  if (allowed) return { exitCode: 0, stdout: "", stderr: "" };
  const body = {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: DENIAL,
    },
  };
  return { exitCode: 2, stdout: JSON.stringify(body), stderr: DENIAL + "\n" };
}

// The role is the hook input's `agent_type` (.agent/scope-guard/README.md, "Environment contract").
export function evaluate(raw: string, allowlistText: string | null, settingsText: string | null): Outcome {
  const record = parseRecord(raw);
  const command = record === null ? "" : commandOf(record);
  const role = record === null ? null : roleOf(record.agent_type);
  const allowlist = allowlistText === null ? null : parseAllowlist(allowlistText);
  const worktreeRoot = settingsText === null ? null : parseWorktreeRoot(settingsText);
  return outcomeOf(decide(allowlist, worktreeRoot, role, command));
}

async function main(): Promise<void> {
  const outcome = evaluate(await readStdin(), readAllowlistFile(), readSettingsFile());
  if (outcome.stderr !== "") process.stderr.write(outcome.stderr);
  if (outcome.stdout !== "") process.stdout.write(outcome.stdout);
  process.exit(outcome.exitCode);
}

if (isEntry(import.meta)) main();
