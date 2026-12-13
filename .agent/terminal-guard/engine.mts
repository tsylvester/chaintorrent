// Terminal guard engine, imported by each adapter (.claude/terminal-guard/guard.mts, .cursor/terminal-guard/guard.mts).
// Policy: docs/agents/process/terminal-policy.md. Branch contract: ./interaction.spec.md. Allowlist DATA: ./allowlist.json.
// Runs under Node 22.18+ (native type stripping); `.mts` makes it an ES module whatever package.json is nearby.

import { readFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

export interface Allowlist {
  allow: string[];
  root: string[];
  receipts: Record<string, string>;
}

// Composition, redirection, and subshell characters: a command holding any of them is never eligible.
const METACHAR = /[;&|<>`$()\n\r]/;
// The receipt suffix, PowerShell or POSIX, ending a command: the text before it, then the receipt file it names.
const RECEIPT_SUFFIX = /^(.+) 2>&1 \| (?:Tee-Object|tee) (\S+)$/;
// A git command naming its location: the location, then the text after the space that follows it.
const GIT_LOCATION = /^git -C (\S+) (.+)$/;
const ALLOWLIST_URL = new URL("./allowlist.json", import.meta.url);
const SETTINGS_URL = new URL("../orchestrate/settings.json", import.meta.url);

export const DENIAL =
  "Terminal commands are blocked by the repo's terminal guard. Allowed: only the " +
  "read-only static-analysis commands bound in .agent/terminal-guard/allowlist.json, and for the " +
  "root session its root entries. Use the internal Read/Grep/Glob tools for files and the fetch " +
  "tool for web references. Tests, running the app, installs, and mutations are denied. If you truly " +
  "need a command, stop and ask the user to run it. Policy: docs/agents/process/terminal-policy.md";

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === "string");
}

function isStringRecord(value: unknown): value is Record<string, string> {
  return isPlainObject(value) && Object.values(value).every((entry) => typeof entry === "string");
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
  const root: unknown = Object.hasOwn(data, "root") ? data.root : [];
  if (!isStringArray(root)) return null;
  const receipts: unknown = Object.hasOwn(data, "receipts") ? data.receipts : {};
  if (!isStringRecord(receipts)) return null;
  return { allow: data.allow, root, receipts };
}

function slashed(value: string): string {
  return value.split("\\").join("/");
}

function withoutTrailingSlash(value: string): string {
  return value.endsWith("/") ? value.slice(0, -1) : value;
}

// The worktree root .agent/orchestrate/settings.json names, beneath which each unit's worktree lies.
export function parseWorktreeRoot(text: string): string | null {
  const data = parseRecord(text);
  if (data === null || !Object.hasOwn(data, "worktreeRoot")) return null;
  const value = data.worktreeRoot;
  if (typeof value !== "string" || value.trim() === "") return null;
  return withoutTrailingSlash(slashed(value.trim()));
}

// Whether `location`, slashed, is `<worktreeRoot>/<name>` for one non-empty segment other than "..".
function isWorktree(location: string, worktreeRoot: string): boolean {
  const prefix = worktreeRoot + "/";
  if (!location.startsWith(prefix)) return false;
  const name = location.slice(prefix.length);
  return name !== "" && name !== ".." && !name.includes("/");
}

// Whether `file` is the receipt file `receipt`, or that file beneath a worktree of `worktreeRoot`.
function isReceiptFile(file: string, receipt: string, worktreeRoot: string | null): boolean {
  if (file === receipt) return true;
  if (worktreeRoot === null || receipt === "") return false;
  const named = slashed(file);
  const tail = "/" + receipt;
  return named.endsWith(tail) && isWorktree(named.slice(0, -tail.length), worktreeRoot);
}

// The role value each adapter reads by its tool's mechanism (.agent/scope-guard/README.md, "Environment contract").
export function roleOf(value: unknown): string | null {
  if (typeof value !== "string" || value.trim() === "") return null;
  return value.trim();
}

// A session that carries no role is the root session, where the orchestrator runs; a dispatched run carries its role.
export function entriesFor(allowlist: Allowlist, role: string | null): string[] {
  if (role !== null) return allowlist.allow;
  return [...allowlist.allow, ...allowlist.root];
}

// A receipt suffix is admitted only on a command a `receipts` prefix admits, naming the receipt of the longest such
// prefix, at the repository root or beneath a worktree.
export function withoutReceipt(command: string, receipts: Record<string, string>, worktreeRoot: string | null): string {
  const trimmed = command.trim();
  const suffixed = RECEIPT_SUFFIX.exec(trimmed);
  if (suffixed === null) return trimmed;
  const [, head, file] = suffixed;
  if (head === undefined || file === undefined) return trimmed;
  let prefix = "";
  let receipt = "";
  for (const [entry, mapped] of Object.entries(receipts)) {
    const candidate = entry.trim();
    const admits = candidate.length > 0 && (head === candidate || head.startsWith(candidate + " "));
    if (admits && candidate.length > prefix.length) {
      prefix = candidate;
      receipt = mapped.trim();
    }
  }
  return prefix !== "" && isReceiptFile(file, receipt, worktreeRoot) ? head : trimmed;
}

// A git command run in a worktree is judged as the command without its location.
export function withoutLocation(command: string, worktreeRoot: string | null): string {
  const trimmed = command.trim();
  if (worktreeRoot === null) return trimmed;
  const located = GIT_LOCATION.exec(trimmed);
  if (located === null) return trimmed;
  const [, location, rest] = located;
  if (location === undefined || rest === undefined) return trimmed;
  return isWorktree(withoutTrailingSlash(slashed(location)), worktreeRoot) ? `git ${rest}` : trimmed;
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

export function decide(
  allowlist: Allowlist | null,
  worktreeRoot: string | null,
  role: string | null,
  command: string,
): boolean {
  if (allowlist === null) return false; // unreadable allowlist: deny everything (fail closed)
  const unreceipted = withoutReceipt(command, allowlist.receipts, worktreeRoot);
  return matches(withoutLocation(unreceipted, worktreeRoot), entriesFor(allowlist, role));
}

export function readAllowlistFile(): string | null {
  try {
    return readFileSync(ALLOWLIST_URL, "utf8");
  } catch {
    return null;
  }
}

export function readSettingsFile(): string | null {
  try {
    return readFileSync(SETTINGS_URL, "utf8");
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
