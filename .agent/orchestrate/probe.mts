// Orchestrator worktree probe: one read-only report of the worktrees beneath `worktreeRoot`, or of those named,
// for checking handoff path lines against disk: docs/agents/process/orchestration/handoff.md.
// Branch contract: ./probe.interaction.spec.md. Runs only read-only git commands and reads receipt files.
// Run:   node .agent/orchestrate/probe.mts [<worktree> ...]   (Node 22.18+)
// Check: node --test .agent/orchestrate/probe.test.mts

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { isEntry, parseRecord } from "../scope-guard/engine.mts";

export const LOCKFILES: ReadonlySet<string> = new Set([
  "Cargo.lock",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "deno.lock",
  "bun.lock",
  "bun.lockb",
]);

export const TAIL_LINES = 5;

export interface GitResult {
  ok: boolean;
  stdout: string;
}

export type Git = (args: readonly string[]) => GitResult;

export interface ReceiptFile {
  modified: Date;
  text: string;
}

export type ReadReceipt = (absolutePath: string) => ReceiptFile | null;

export interface WorktreeEntry {
  path: string;
  head: string;
}

export interface Change {
  status: string;
  path: string;
}

export interface Receipt {
  file: string;
  modified: string;
  tail: string[];
}

export interface WorktreeReport {
  path: string;
  exists: boolean;
  head: string | null;
  landed: boolean | null;
  changes: Change[];
  receipts: Receipt[];
}

export interface ProbeReport {
  head: string;
  worktrees: WorktreeReport[];
}

// Each `git worktree list --porcelain` block holding both a worktree path and a HEAD, in listed order.
export function parseWorktreeList(porcelain: string): WorktreeEntry[] {
  const entries: WorktreeEntry[] = [];
  let current: { path?: string; head?: string } = {};
  const flush = (): void => {
    if (current.path !== undefined && current.head !== undefined) {
      entries.push({ path: current.path, head: current.head });
    }
    current = {};
  };
  for (const line of porcelain.split(/\r?\n/)) {
    if (line === "") flush();
    else if (line.startsWith("worktree ")) current.path = line.slice("worktree ".length);
    else if (line.startsWith("HEAD ")) current.head = line.slice("HEAD ".length);
  }
  flush();
  return entries;
}

function unquote(text: string): string {
  return text.length >= 2 && text.startsWith('"') && text.endsWith('"') ? text.slice(1, -1) : text;
}

// Each non-empty `git status --porcelain` line as its two status columns and its (new) path.
export function parseStatus(porcelain: string): Change[] {
  const changes: Change[] = [];
  for (const line of porcelain.split(/\r?\n/)) {
    if (line.length < 4) continue;
    const rest = line.slice(3);
    const arrow = rest.indexOf(" -> ");
    changes.push({ status: line.slice(0, 2), path: unquote(arrow === -1 ? rest : rest.slice(arrow + 4)) });
  }
  return changes;
}

// A receipt at the worktree root, or a lockfile anywhere: changes that do not keep a worktree from being free.
export function isNoise(file: string, receipts: readonly string[]): boolean {
  const posix = file.replaceAll("\\", "/");
  return receipts.includes(posix) || LOCKFILES.has(path.posix.basename(posix));
}

export function tailLines(text: string, count: number): string[] {
  const lines = text
    .split(/\r?\n/)
    .map((line) => line.trimEnd())
    .filter((line) => line !== "");
  return lines.slice(Math.max(0, lines.length - count));
}

function normalized(file: string): string {
  const resolved = path.resolve(file).replaceAll("\\", "/");
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function isBeneath(child: string, parent: string): boolean {
  return normalized(child).startsWith(`${normalized(parent).replace(/\/$/, "")}/`);
}

function relativeTo(root: string, file: string): string {
  return path.relative(path.resolve(root), path.resolve(file)).replaceAll("\\", "/");
}

function nameList(stdout: string): string[] {
  return stdout.split(/\r?\n/).filter((line) => line !== "");
}

function landedOf(entry: WorktreeEntry, head: string, receipts: readonly string[], git: Git): boolean {
  if (git(["merge-base", "--is-ancestor", entry.head, head]).ok) return true;
  const changed = git(["diff", "--name-only", `${head}...${entry.head}`]);
  if (!changed.ok) return false;
  const paths = nameList(changed.stdout).filter((file) => !isNoise(file, receipts));
  if (paths.length === 0) return true;
  const differing = git(["diff", "--name-only", entry.head, head, "--", ...paths]);
  return differing.ok && nameList(differing.stdout).length === 0;
}

function receiptsOf(worktree: string, receipts: readonly string[], readReceipt: ReadReceipt): Receipt[] {
  const found: Receipt[] = [];
  for (const file of [...receipts].sort()) {
    const receipt = readReceipt(path.join(worktree, file));
    if (receipt !== null) {
      found.push({ file, modified: receipt.modified.toISOString(), tail: tailLines(receipt.text, TAIL_LINES) });
    }
  }
  return found;
}

function reportOf(
  root: string,
  target: string,
  entry: WorktreeEntry | null,
  head: string,
  receipts: readonly string[],
  git: Git,
  readReceipt: ReadReceipt,
): WorktreeReport {
  const shown = relativeTo(root, target);
  if (entry === null) {
    return { path: shown, exists: false, head: null, landed: null, changes: [], receipts: [] };
  }
  const status = git(["-C", entry.path, "status", "--porcelain", "--untracked-files=all"]);
  return {
    path: shown,
    exists: true,
    head: entry.head,
    landed: landedOf(entry, head, receipts, git),
    changes: parseStatus(status.stdout).filter((change) => !isNoise(change.path, receipts)),
    receipts: receiptsOf(entry.path, receipts, readReceipt),
  };
}

export function probe(
  root: string,
  worktreeRoot: string,
  receipts: readonly string[],
  requested: readonly string[],
  git: Git,
  readReceipt: ReadReceipt,
): ProbeReport {
  const headResult = git(["rev-parse", "HEAD"]);
  if (!headResult.ok) throw new Error("git rev-parse HEAD failed");
  const head = headResult.stdout.trim();
  const scope = path.resolve(root, worktreeRoot);
  const inScope = parseWorktreeList(git(["worktree", "list", "--porcelain"]).stdout).filter((entry) =>
    isBeneath(entry.path, scope),
  );
  const targets = requested.length === 0 ? inScope.map((entry) => entry.path) : requested.map((r) => path.resolve(root, r));
  const worktrees = targets.map((target) => {
    const entry = inScope.find((candidate) => normalized(candidate.path) === normalized(target)) ?? null;
    return reportOf(root, target, entry, head, receipts, git, readReceipt);
  });
  return { head, worktrees };
}

function gitIn(cwd: string): Git {
  return (args) => {
    try {
      const stdout = execFileSync("git", args, {
        cwd,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        maxBuffer: 64 * 1024 * 1024,
      });
      return { ok: true, stdout };
    } catch {
      return { ok: false, stdout: "" };
    }
  };
}

function readReceiptFile(absolutePath: string): ReceiptFile | null {
  if (!existsSync(absolutePath)) return null;
  return { modified: statSync(absolutePath).mtime, text: readFileSync(absolutePath, "utf8") };
}

function readJson(file: string): Record<string, unknown> {
  const record = parseRecord(readFileSync(file, "utf8"));
  if (record === null) throw new Error(`${file} is not a JSON object`);
  return record;
}

function main(): void {
  try {
    const top = gitIn(process.cwd())(["rev-parse", "--show-toplevel"]);
    if (!top.ok) throw new Error("not inside a git repository");
    const root = top.stdout.trim();
    const worktreeRoot = readJson(path.join(root, ".agent", "orchestrate", "settings.json")).worktreeRoot;
    if (typeof worktreeRoot !== "string") throw new Error("worktreeRoot is not set in .agent/orchestrate/settings.json");
    const receiptMap = readJson(path.join(root, ".agent", "terminal-guard", "allowlist.json")).receipts;
    const receipts =
      receiptMap !== null && typeof receiptMap === "object"
        ? [...new Set(Object.values(receiptMap).filter((value): value is string => typeof value === "string"))]
        : [];
    const report = probe(root, worktreeRoot, receipts, process.argv.slice(2), gitIn(root), readReceiptFile);
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    process.exitCode = 0;
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}

if (isEntry(import.meta)) main();
