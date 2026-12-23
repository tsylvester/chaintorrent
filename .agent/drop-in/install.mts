// Drop-in installer: copies this harness into an existing repo. It adds files and never changes one the repo holds.
// Branch contract: ./install.interaction.spec.md. The owner runs it, from a checkout of the harness.
// Run:   node .agent/drop-in/install.mts <path to the repo>   (Node 22.18+)
// Check: node --test .agent/drop-in/install.test.mts

import { execFileSync } from "node:child_process";
import { constants, copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { isEntry, isPlainObject, parseRecord } from "../scope-guard/engine.mts";

export const REPORT_FILE = ".agent/drop-in/report.json";
export const INCOMING_DIR = ".agent/drop-in/incoming";

export const HARNESS_PATHS: readonly string[] = [
  ".agent/",
  ".claude/",
  ".codex/",
  ".config/nextest.toml",
  ".cursor/",
  ".devin/",
  ".github/copilot-instructions.md",
  ".github/skills/",
  ".gitignore",
  ".vscode/",
  ".windsurf/",
  "AGENTS.md",
  "CLAUDE.md",
  "docs/agents/",
  "docs/development-flow-README.md",
  "docs/development-flow.md",
  "docs/templates/",
];

// Files beneath HARNESS_PATHS that belong to one checkout and not to the harness.
export const LOCAL_PATHS: readonly RegExp[] = [
  /^\.agent\/(handoffs|worktrees)\//,
  /^\.agent\/drop-in\/(incoming\/|report\.json$)/,
  /(^|\/)target\//,
  /\.local\.(json|toml)$/,
];

export const PLANNING_DIRS: readonly string[] = ["docs/planning", "docs/research", "docs/owner-queue"];

export const WARNING =
  "WARNING: drop-in is UNTESTED on a real project. Use it only on a clean branch made for it, " +
  "review every change before you merge, and keep the branch away from anything you deploy.";

export interface RepoState {
  isRepoRoot: boolean;
  isHarness: boolean;
  installed: boolean;
  hasCommit: boolean;
  branch: string | null;
  defaultBranch: string | null;
  changes: string;
}

export type HostFile = { kind: "absent" } | { kind: "outside" } | { kind: "text"; text: string };

export type Placement = "install" | "same" | "conflict";

export interface InstallReport {
  sourceCommit: string;
  branch: string;
  installed: string[];
  conflicts: string[];
  occupied: string[];
  ignored: string[];
}

interface GitResult {
  ok: boolean;
  stdout: string;
}

export function isHarnessFile(file: string): boolean {
  const named = HARNESS_PATHS.some((entry) => (entry.endsWith("/") ? file.startsWith(entry) : file === entry));
  return named && !LOCAL_PATHS.some((pattern) => pattern.test(file));
}

export function refusal(state: RepoState): string | null {
  if (!state.isRepoRoot) return "the target is not the root folder of a git repo";
  if (state.isHarness) return "the target is this harness itself";
  if (state.installed) return `${REPORT_FILE} exists: the harness is already installed there`;
  if (!state.hasCommit) return "the repo has no commit to return to";
  if (state.branch === null) return "no branch is checked out in the repo";
  if (["main", "master", state.defaultBranch].includes(state.branch)) {
    return `'${state.branch}' is the repo's main branch: make a new one first, with git switch -c try-harness`;
  }
  if (state.changes.trim() !== "") return "the repo has uncommitted or untracked files: commit or remove them first";
  return null;
}

export function classify(source: string, host: HostFile): Placement {
  if (host.kind === "absent") return "install";
  if (host.kind === "outside") return "conflict";
  const unix = (text: string): string => text.replaceAll("\r\n", "\n");
  return unix(source) === unix(host.text) ? "same" : "conflict";
}

function git(cwd: string, args: readonly string[], input = ""): GitResult {
  try {
    const stdout = execFileSync("git", args, {
      cwd,
      input,
      encoding: "utf8",
      stdio: ["pipe", "pipe", "ignore"],
      maxBuffer: 64 * 1024 * 1024,
    });
    return { ok: true, stdout };
  } catch {
    return { ok: false, stdout: "" };
  }
}

function lines(result: GitResult): string[] {
  return result.stdout.split("\0").filter((entry) => entry !== "");
}

function trimmed(result: GitResult): string | null {
  return result.ok && result.stdout.trim() !== "" ? result.stdout.trim() : null;
}

function isPresent(file: string): boolean {
  try {
    lstatSync(file);
    return true;
  } catch {
    return false;
  }
}

// True where the nearest existing folder above `file` lies, once links are followed, inside `root`.
function staysInside(root: string, file: string): boolean {
  let folder = path.dirname(file);
  while (!existsSync(folder)) folder = path.dirname(folder);
  const relative = path.relative(realpathSync(root), realpathSync(folder));
  return relative === "" || (!path.isAbsolute(relative) && relative.split(path.sep)[0] !== "..");
}

function readHost(root: string, file: string): HostFile {
  const target = path.join(root, file);
  if (!staysInside(root, target)) return { kind: "outside" };
  if (!isPresent(target)) return { kind: "absent" };
  if (!lstatSync(target).isFile()) return { kind: "outside" };
  return { kind: "text", text: readFileSync(target, "utf8") };
}

function stateOf(source: string, host: string): RepoState {
  const top = trimmed(git(host, ["rev-parse", "--show-toplevel"]));
  const isRepoRoot = top !== null && realpathSync(top) === realpathSync(host);
  const remote = trimmed(git(host, ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"]));
  return {
    isRepoRoot,
    isHarness: realpathSync(host) === realpathSync(source),
    installed: existsSync(path.join(host, REPORT_FILE)),
    hasCommit: git(host, ["rev-parse", "--verify", "HEAD"]).ok,
    branch: trimmed(git(host, ["symbolic-ref", "--short", "HEAD"])),
    defaultBranch: remote === null ? null : remote.replace(/^origin\//, ""),
    changes: git(host, ["status", "--porcelain", "--untracked-files=all"]).stdout,
  };
}

function receiptsOf(source: string): string[] {
  const allowlist = parseRecord(readFileSync(path.join(source, ".agent/terminal-guard/allowlist.json"), "utf8"));
  const receipts = allowlist?.receipts;
  if (!isPlainObject(receipts)) return [];
  return [...new Set(Object.values(receipts).filter((value): value is string => typeof value === "string"))];
}

export function install(source: string, host: string): { refused: string } | { report: InstallReport } {
  if (!existsSync(host)) return { refused: `${host} does not exist` };
  const state = stateOf(source, host);
  const refused = refusal(state);
  if (refused !== null) return { refused };

  const listed = git(source, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]);
  if (!listed.ok) return { refused: "the harness's own files could not be listed with git" };
  const files = lines(listed).filter((file) => isHarnessFile(file) && existsSync(path.join(source, file))).sort();

  const occupied = lines(git(host, ["ls-files", "-z", "--", ...PLANNING_DIRS]));
  const installed: string[] = [];
  const conflicts: string[] = [];
  for (const file of files) {
    const from = path.join(source, file);
    const placement = classify(readFileSync(from, "utf8"), readHost(host, file));
    if (placement === "same") continue;
    const to = placement === "install" ? path.join(host, file) : path.join(host, INCOMING_DIR, `${file}.incoming`);
    mkdirSync(path.dirname(to), { recursive: true });
    copyFileSync(from, to, constants.COPYFILE_EXCL);
    (placement === "install" ? installed : conflicts).push(file);
  }

  const checked = [...installed, ...receiptsOf(source)];
  const ignored = lines(git(host, ["check-ignore", "--no-index", "-z", "--stdin"], checked.join("\0")));
  const report: InstallReport = {
    sourceCommit: trimmed(git(source, ["rev-parse", "HEAD"])) ?? "unknown",
    branch: state.branch ?? "",
    installed,
    conflicts,
    occupied,
    ignored,
  };
  mkdirSync(path.dirname(path.join(host, REPORT_FILE)), { recursive: true });
  writeFileSync(path.join(host, REPORT_FILE), `${JSON.stringify(report, null, 2)}\n`, { flag: "wx" });
  return { report };
}

function main(): void {
  const target = process.argv[2];
  const source = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
  process.stdout.write(`${WARNING}\n\n`);
  if (target === undefined) {
    process.stderr.write("Usage: node .agent/drop-in/install.mts <path to the repo>\n");
    process.exitCode = 1;
    return;
  }
  const result = install(source, path.resolve(target));
  if ("refused" in result) {
    process.stderr.write(`Nothing was installed: ${result.refused}.\n`);
    process.exitCode = 1;
    return;
  }
  const { report } = result;
  process.stdout.write(
    `Installed ${report.installed.length} files on branch '${report.branch}'. No existing file was changed.\n` +
      `Left for you to merge: ${report.conflicts.length}. Report: ${REPORT_FILE}\n` +
      "Next: start an agent session in that repo and hand it .cursor/commands/dropIn.prompt.md\n",
  );
}

if (isEntry(import.meta)) main();
