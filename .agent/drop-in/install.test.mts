// Tests for the drop-in installer. Branch contract: ./install.interaction.spec.md
// Run: node --test .agent/drop-in/install.test.mts  (Node 22.18+)
// The install tests create git repos beneath the system's temporary folder and remove them.

import { test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { INCOMING_DIR, REPORT_FILE, classify, install, isHarnessFile, refusal, type RepoState } from "./install.mts";

const SOURCE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

const READY: RepoState = {
  isRepoRoot: true,
  isHarness: false,
  installed: false,
  hasCommit: true,
  branch: "try-harness",
  defaultBranch: "trunk",
  changes: "",
};

function run(cwd: string, ...args: string[]): string {
  return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
}

// A committed repo holding `files`, on the branch `try-harness`.
function hostRepo(context: TestContext, files: Record<string, string>): string {
  const root = mkdtempSync(path.join(os.tmpdir(), "drop-in-"));
  context.after(() => rmSync(root, { recursive: true, force: true }));
  run(root, "init", "--quiet");
  run(root, "config", "core.autocrlf", "false");
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    writeFileSync(path.join(root, file), text);
  }
  run(root, "add", "--all");
  run(root, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "--quiet", "--no-verify", "-m", "host");
  run(root, "checkout", "--quiet", "-b", "try-harness");
  return root;
}

test("isHarnessFile admits the harness and refuses one checkout's own files", () => {
  for (const file of ["CLAUDE.md", ".agent/scope-guard/engine.mts", "docs/agents/index.md", ".github/skills/plan/SKILL.md"]) {
    assert.equal(isHarnessFile(file), true, file);
  }
  for (const file of [
    "README.md",
    "test.log",
    "docs/planning/concept.md",
    ".agent/handoffs/orchestrate@1.md",
    ".agent/nextest-measure/target/debug/x",
    ".claude/settings.local.json",
    ".devin/config.local.json",
    ".agent/drop-in/report.json",
    ".github/workflows/ci.yml",
  ]) {
    assert.equal(isHarnessFile(file), false, file);
  }
});

test("refusal is null only for a clean, committed repo on a branch of its own", () => {
  assert.equal(refusal(READY), null);
  const refused: Partial<RepoState>[] = [
    { isRepoRoot: false },
    { isHarness: true },
    { installed: true },
    { hasCommit: false },
    { branch: null },
    { branch: "main" },
    { branch: "master" },
    { branch: "trunk" },
    { changes: "?? notes.txt\n" },
  ];
  for (const change of refused) assert.notEqual(refusal({ ...READY, ...change }), null, JSON.stringify(change));
});

test("classify installs an absent file, skips the same text, and reports any other", () => {
  assert.equal(classify("a\n", { kind: "absent" }), "install");
  assert.equal(classify("a\n", { kind: "text", text: "a\r\n" }), "same");
  assert.equal(classify("a\n", { kind: "text", text: "b\n" }), "conflict");
  assert.equal(classify("a\n", { kind: "outside" }), "conflict");
});

test("install adds the harness and changes no file the repo holds", (context) => {
  const files = {
    "src/index.js": "module.exports = 1;\n",
    "CLAUDE.md": "# Our rules\n",
    ".gitignore": "*.log\n",
    "docs/planning/roadmap.md": "# Ours\n",
  };
  const host = hostRepo(context, files);

  const result = install(SOURCE, host);

  assert.ok("report" in result);
  for (const [file, text] of Object.entries(files)) assert.equal(readFileSync(path.join(host, file), "utf8"), text, file);
  assert.equal(run(host, "diff", "--name-only", "HEAD"), "");
  assert.deepEqual(result.report.conflicts, [".gitignore", "CLAUDE.md"]);
  assert.deepEqual(result.report.occupied, ["docs/planning/roadmap.md"]);
  assert.ok(result.report.installed.includes("docs/agents/index.md"));
  assert.ok(existsSync(path.join(host, "docs/agents/index.md")));
  assert.ok(existsSync(path.join(host, INCOMING_DIR, "CLAUDE.md.incoming")));
  assert.ok(result.report.ignored.includes("check.log"));
  assert.deepEqual(JSON.parse(readFileSync(path.join(host, REPORT_FILE), "utf8")), result.report);
});

test("install writes nothing to a repo with an uncommitted file, and refuses a second install", (context) => {
  const host = hostRepo(context, { "src/index.js": "module.exports = 1;\n" });
  writeFileSync(path.join(host, "draft.txt"), "mine\n");

  assert.ok("refused" in install(SOURCE, host));
  assert.equal(run(host, "status", "--porcelain", "--untracked-files=all"), "?? draft.txt\n");

  rmSync(path.join(host, "draft.txt"));
  assert.ok("report" in install(SOURCE, host));
  assert.ok("refused" in install(SOURCE, host));
});
