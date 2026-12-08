// Terminal guard engine, imported by each adapter (.claude/terminal-guard/guard.mts, .cursor/terminal-guard/guard.mts).
// Policy: docs/agents/terminal-policy.md. Branch contract: ./interaction.spec.md. Allowlist DATA: ./allowlist.json.
// Runs under Node 22.18+ (native type stripping); `.mts` makes it an ES module whatever package.json is nearby.

import { readFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

export interface Allowlist {
  allow: string[];
  roles: Record<string, string[]>;
}

// Composition, redirection, and subshell characters: a command holding any of them is never eligible.
const METACHAR = /[;&|<>`$()\n\r]/;
const ALLOWLIST_URL = new URL("./allowlist.json", import.meta.url);

export const DENIAL =
  "Terminal commands are blocked by the repo's terminal guard. Allowed: only the " +
  "read-only static-analysis commands bound in .agent/terminal-guard/allowlist.json, and for the " +
  "orchestrate role its role entries. Use the internal Read/Grep/Glob tools for files and the fetch " +
  "tool for web references. Tests, running the app, installs, and mutations are denied. If you truly " +
  "need a command, stop and ask the user to run it. Policy: docs/agents/terminal-policy.md";

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === "string");
}

export function parseRecord(raw: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(raw);
    return isPlainObject(value) ? value : null;
  } catch {
    return null;
  }
}

export function parseAllowlist(text: string): Allowlist | null {
  const data = parseRecord(text);
  if (data === null || !isStringArray(data.allow)) return null;
  if (!Object.hasOwn(data, "roles")) return { allow: data.allow, roles: {} };
  const roles = data.roles;
  if (!isPlainObject(roles)) return null;
  const result: Record<string, string[]> = {};
  for (const [name, entries] of Object.entries(roles)) {
    if (!isStringArray(entries)) return null;
    result[name] = entries;
  }
  return { allow: data.allow, roles: result };
}

// The role value each adapter reads by its tool's mechanism (.agent/scope-guard/README.md, "Environment contract").
export function roleOf(value: unknown): string | null {
  if (typeof value !== "string" || value.trim() === "") return null;
  return value.trim();
}

export function entriesFor(allowlist: Allowlist, role: string | null): string[] {
  if (role === null || !Object.hasOwn(allowlist.roles, role)) return allowlist.allow;
  return [...allowlist.allow, ...allowlist.roles[role]];
}

export function matches(command: string, entries: string[]): boolean {
  const trimmed = command.trim();
  if (trimmed === "") return false; // empty: deny (fail closed)
  if (METACHAR.test(trimmed)) return false; // composed: deny
  return entries.some((entry) => {
    const prefix = entry.trim();
    return prefix.length > 0 && (trimmed === prefix || trimmed.startsWith(prefix + " "));
  });
}

export function decide(allowlist: Allowlist | null, role: string | null, command: string): boolean {
  if (allowlist === null) return false; // unreadable allowlist: deny everything (fail closed)
  return matches(command, entriesFor(allowlist, role));
}

export function readAllowlistFile(): string | null {
  try {
    return readFileSync(ALLOWLIST_URL, "utf8");
  } catch {
    return null;
  }
}

// `import.meta.main` exists from Node 24.2; earlier Node compares the module URL with the entry script.
export function isEntry(meta: { url: string; main?: boolean }): boolean {
  if (typeof meta.main === "boolean") return meta.main;
  const entry = process.argv[1];
  return entry !== undefined && pathToFileURL(path.resolve(entry)).href === meta.url;
}

export async function readStdin(): Promise<string> {
  try {
    process.stdin.setEncoding("utf8");
    let raw = "";
    for await (const chunk of process.stdin) raw += chunk;
    return raw;
  } catch {
    return ""; // unreadable input: no command, which every adapter denies
  }
}
