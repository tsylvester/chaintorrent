// Cursor adapter of the terminal guard: a `beforeShellExecution` hook.
// Translates Cursor hook input and output only; the engine is .agent/terminal-guard/engine.mts.
// Branch contract: ./interaction.spec.md. Setup and limits: ./README.md. Registered in .cursor/hooks.json.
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
} from "../../.agent/terminal-guard/engine.mts";

export type ResponseBody =
  | { permission: "allow" }
  | { continue: true; permission: "deny"; agentMessage: string };

// Cursor sends the shell command as `command`; a nested `tool_input.command` is read too.
export function commandOf(record: Record<string, unknown>): string {
  if (typeof record.command === "string") return record.command;
  const input = record.tool_input;
  if (isPlainObject(input) && typeof input.command === "string") return input.command;
  return "";
}

export function responseBody(allowed: boolean): ResponseBody {
  if (allowed) return { permission: "allow" };
  return { continue: true, permission: "deny", agentMessage: DENIAL };
}

// Cursor carries no role into its hooks (.agent/scope-guard/README.md, "Environment contract"),
// so every command is decided with no role, as the root session's: the `allow` and `root` entries.
export function evaluate(raw: string, allowlistText: string | null, settingsText: string | null): ResponseBody {
  const record = parseRecord(raw);
  const command = record === null ? "" : commandOf(record);
  const allowlist = allowlistText === null ? null : parseAllowlist(allowlistText);
  const worktreeRoot = settingsText === null ? null : parseWorktreeRoot(settingsText);
  return responseBody(decide(allowlist, worktreeRoot, null, command));
}

async function main(): Promise<void> {
  process.stdout.write(JSON.stringify(evaluate(await readStdin(), readAllowlistFile(), readSettingsFile())));
  process.exit(0);
}

if (isEntry(import.meta)) main();
