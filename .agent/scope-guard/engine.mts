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
  protected: string[];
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

export type SettingsReader = (projectDir: string) => string | null;

export const ALLOW: Decision = { allowed: true, reason: "" };

const POLICY_FILE = ".agent/scope-guard/policy.json";
const SETTINGS_FILE = ".agent/orchestrate/settings.json";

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
  const guarded = Object.hasOwn(data, "protected") ? data.protected : [];
  if (!isStringArray(guarded)) return null;
  const result: Record<string, RolePolicy> = {};
  for (const [name, entry] of Object.entries(roles)) {
    if (!isPlainObject(entry) || !isPathList(entry.read) || !isPathList(entry.write)) return null;
    result[name] = { read: entry.read, write: entry.write };
  }
  return { roles: result, protected: guarded };
}

// The worktree root .agent/orchestrate/settings.json names, beneath which each unit's worktree lies.
export function parseWorktreeRoot(text: string): string | null {
  const data = parseRecord(text);
  if (data === null || !Object.hasOwn(data, "worktreeRoot")) return null;
  const value = data.worktreeRoot;
  if (typeof value !== "string" || value.trim() === "") return null;
  const slashed = value.trim().split("\\").join("/");
  return slashed.endsWith("/") ? slashed.slice(0, -1) : slashed;
}

// The part of `relative` beneath `<worktreeRoot>/<name>` ("" for the worktree itself), or null when it lies in none.
function withinWorktree(relative: string, worktreeRoot: string, platform: string): string | null {
  const cased = (value: string): string => (platform === "win32" ? value.toLowerCase() : value);
  const prefix = cased(worktreeRoot) + "/";
  if (!cased(relative).startsWith(prefix)) return null;
  const rest = relative.slice(prefix.length);
  const slash = rest.indexOf("/");
  const name = slash === -1 ? rest : rest.slice(0, slash);
  if (name === "") return null;
  return slash === -1 ? "" : rest.slice(slash + 1);
}

export function normalize(
  projectDir: string,
  target: string,
  platform: string,
  worktreeRoot: string | null,
): string | null {
  const absolute = path.resolve(projectDir, target);
  const relativeNative = path.relative(projectDir, absolute);
  if (relativeNative === "") return "";
  if (path.isAbsolute(relativeNative)) return null;
  const relative = relativeNative.split(path.sep).join("/");
  if (relative === ".." || relative.startsWith("../")) return null;
  const within = worktreeRoot === null ? null : withinWorktree(relative, worktreeRoot, platform);
  const result = within ?? relative;
  return platform === "win32" ? result.toLowerCase() : result;
}

export function admits(list: PathList, relative: string, platform: string): boolean {
  if (list === "any") return true;
  if (relative === "") return false;
  return list.some((raw) => {
    const slashed = raw.split("\\").join("/");
    const cased = platform === "win32" ? slashed.toLowerCase() : slashed;
    const base = cased.endsWith("/") ? cased.slice(0, -1) : cased;
    return base.length > 0 && (relative === base || relative.startsWith(base + "/"));
  });
}

export function decide(
  policy: Policy | null,
  role: string,
  projectDir: string,
  call: Call,
  platform: string,
  worktreeRoot: string | null,
): Decision {
  if (policy === null) return { allowed: false, reason: "the scope policy is unreadable" };
  if (!Object.hasOwn(policy.roles, role)) return ALLOW; // an agent the policy does not govern
  if (call.kind === "other") return ALLOW;
  if (call.kind === "write" && call.target === null) return { allowed: false, reason: `${call.label} named no path` };
  const relative = normalize(projectDir, call.target ?? ".", platform, worktreeRoot);
  if (relative === null) return { allowed: false, reason: `${call.target} is outside the project` };
  if (call.kind === "write" && admits(policy.protected, relative, platform)) {
    return { allowed: false, reason: `${relative} is protected: no role may write it` };
  }
  const rolePolicy = policy.roles[role];
  const list = call.kind === "write" ? rolePolicy.write : rolePolicy.read;
  if (admits(list, relative, platform)) return ALLOW;
  const shown = relative === "" ? "the project root" : relative;
  return { allowed: false, reason: `the ${role} role may not ${call.kind} ${shown}` };
}

// The role value each adapter reads by its tool's mechanism (README.md, "Environment contract").
export function roleOf(value: unknown): string | null {
  if (typeof value !== "string" || value.trim() === "") return null;
  return value.trim();
}

export function decideCall(
  role: string,
  projectDir: string,
  call: Call,
  readPolicyText: PolicyReader,
  readSettingsText: SettingsReader,
  platform: string,
): Decision {
  const text = readPolicyText(projectDir);
  const policy = text === null ? null : parsePolicy(text);
  const settings = readSettingsText(projectDir);
  const worktreeRoot = settings === null ? null : parseWorktreeRoot(settings);
  return decide(policy, role, projectDir, call, platform, worktreeRoot);
}

export function denialMessage(reason: string): string {
  return `Blocked by the repo's scope guard: ${reason}. Policy: ${POLICY_FILE}; ` +
    "orchestrated runs: docs/agents/process/orchestration.md";
}

export function readPolicyFile(projectDir: string): string | null {
  try {
    return readFileSync(path.join(projectDir, ...POLICY_FILE.split("/")), "utf8");
  } catch {
    return null;
  }
}

export function readSettingsFile(projectDir: string): string | null {
  try {
    return readFileSync(path.join(projectDir, ...SETTINGS_FILE.split("/")), "utf8");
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
