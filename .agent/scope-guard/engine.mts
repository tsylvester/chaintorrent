// Scope guard engine, imported by each adapter (.claude/hooks/scope-guard.mts, .cursor/scope-guard/guard.mts).
// Rules: ./README.md. Branch contract: ./interaction.spec.md. Policy DATA: ./policy.json.
// Runs under Node 22.18+ (native type stripping); `.mts` makes it an ES module whatever package.json is nearby.

import { readFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

export type PathList = "any" | string[];

export interface RolePolicy {
  read: PathList;
  write: PathList;
}

export interface Policy {
  roles: Record<string, RolePolicy>;
}

export interface Decision {
  allowed: boolean;
  reason: string;
}

export type CallKind = "read" | "write" | "other";

export interface Call {
  kind: CallKind;
  label: string;
  target: string | null;
}

export type Env = Record<string, string | undefined>;

export type PolicyReader = (projectDir: string) => string | null;

export const ALLOW: Decision = { allowed: true, reason: "" };

const WRITE_PATHS_TOKEN = "$AGENT_WRITE_PATHS";
const POLICY_FILE = ".agent/scope-guard/policy.json";

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === "string");
}

function isPathList(value: unknown): value is PathList {
  return value === "any" || isStringArray(value);
}

function parseJson(text: string): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false };
  }
}

export function parseRecord(raw: string): Record<string, unknown> | null {
  const parsed = parseJson(raw);
  return parsed.ok && isPlainObject(parsed.value) ? parsed.value : null;
}

export function parsePolicy(text: string): Policy | null {
  const data = parseRecord(text);
  if (data === null || !Object.hasOwn(data, "roles")) return null;
  const roles = data.roles;
  if (!isPlainObject(roles)) return null;
  const result: Record<string, RolePolicy> = {};
  for (const [name, entry] of Object.entries(roles)) {
    if (!isPlainObject(entry) || !isPathList(entry.read) || !isPathList(entry.write)) return null;
    result[name] = { read: entry.read, write: entry.write };
  }
  return { roles: result };
}

export function parseWritePaths(raw: string | undefined): string[] | null {
  if (raw === undefined || raw.trim() === "") return [];
  const parsed = parseJson(raw);
  if (!parsed.ok || !isStringArray(parsed.value)) return null;
  return parsed.value;
}

export function normalize(projectDir: string, target: string, platform: string): string | null {
  const absolute = path.resolve(projectDir, target);
  const relativeNative = path.relative(projectDir, absolute);
  if (relativeNative === "") return "";
  if (path.isAbsolute(relativeNative)) return null;
  const relative = relativeNative.split(path.sep).join("/");
  if (relative === ".." || relative.startsWith("../")) return null;
  return platform === "win32" ? relative.toLowerCase() : relative;
}

export function expand(list: string[], writePaths: string[]): string[] {
  return list.flatMap((entry) => (entry === WRITE_PATHS_TOKEN ? writePaths : [entry]));
}

export function admits(list: PathList, relative: string, writePaths: string[], platform: string): boolean {
  if (list === "any") return true;
  if (relative === "") return false;
  return expand(list, writePaths).some((raw) => {
    const slashed = raw.split("\\").join("/");
    const cased = platform === "win32" ? slashed.toLowerCase() : slashed;
    const base = cased.endsWith("/") ? cased.slice(0, -1) : cased;
    return base.length > 0 && (relative === base || relative.startsWith(base + "/"));
  });
}

export function decide(
  policy: Policy | null,
  role: string,
  writePaths: string[] | null,
  projectDir: string,
  call: Call,
  platform: string,
): Decision {
  if (policy === null) return { allowed: false, reason: "the scope policy is unreadable" };
  if (!Object.hasOwn(policy.roles, role)) return { allowed: false, reason: `the role '${role}' is not in the scope policy` };
  if (writePaths === null) return { allowed: false, reason: "AGENT_WRITE_PATHS is not a JSON array of paths" };
  if (call.kind === "other") return ALLOW;
  if (call.kind === "write" && call.target === null) return { allowed: false, reason: `${call.label} named no path` };
  const relative = normalize(projectDir, call.target ?? ".", platform);
  if (relative === null) return { allowed: false, reason: `${call.target} is outside the project` };
  const rolePolicy = policy.roles[role];
  const list = call.kind === "write" ? rolePolicy.write : rolePolicy.read;
  if (admits(list, relative, writePaths, platform)) return ALLOW;
  const shown = relative === "" ? "the project root" : relative;
  return { allowed: false, reason: `the ${role} role may not ${call.kind} ${shown}` };
}

export function roleOf(env: Env): string | null {
  const role = env.AGENT_ROLE;
  if (role === undefined || role.trim() === "") return null;
  return role.trim();
}

export function decideCall(
  role: string,
  env: Env,
  projectDir: string,
  call: Call,
  readPolicyText: PolicyReader,
  platform: string,
): Decision {
  const text = readPolicyText(projectDir);
  const policy = text === null ? null : parsePolicy(text);
  return decide(policy, role, parseWritePaths(env.AGENT_WRITE_PATHS), projectDir, call, platform);
}

export function denialMessage(reason: string): string {
  return `Blocked by the repo's scope guard: ${reason}. Policy: ${POLICY_FILE}; ` +
    "orchestrated runs: docs/agents/orchestration.md";
}

export function readPolicyFile(projectDir: string): string | null {
  try {
    return readFileSync(path.join(projectDir, ...POLICY_FILE.split("/")), "utf8");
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
    return ""; // unreadable input: the adapters read "" as no decision outside a run and a deny within one
  }
}
