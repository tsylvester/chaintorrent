// Unit tests for the orchestrator worktree probe. Branch contract: ./probe.interaction.spec.md
// Run: node --test .agent/orchestrate/probe.test.mts  (Node 22.18+)

import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import {
  isNoise,
  parseStatus,
  parseWorktreeList,
  probe,
  tailLines,
  type Git,
  type ReadReceipt,
  type ReceiptFile,
} from "./probe.mts";

const ROOT = path.resolve("/repo");
const WT_A = `${ROOT}/.agent/worktrees/a`;
const WT_B = `${ROOT}/.agent/worktrees/b`;
const WT_C = `${ROOT}/.agent/worktrees/c`;
const RECEIPTS = ["check.log", "lint.log", "test.log"];
const WORKTREE_LIST = [
  `worktree ${ROOT}`, "HEAD 1111", "branch refs/heads/main", "",
  `worktree ${WT_A}`, "HEAD aaaa", "detached", "",
  `worktree ${WT_B}`, "HEAD bbbb", "detached", "",
  `worktree ${WT_C}`, "HEAD cccc", "detached", "",
].join("\n");

// A git runner answering each command from a table; any other command fails.
function fakeGit(table: Record<string, string | false>): Git {
  return (args) => {
    const answer = table[args.join(" ")];
    return answer === undefined || answer === false ? { ok: false, stdout: "" } : { ok: true, stdout: answer };
  };
}

function fakeReceipts(files: Record<string, ReceiptFile>): ReadReceipt {
  return (absolutePath) => files[absolutePath] ?? null;
}

function repoGit(): Git {
  return fakeGit({
    "rev-parse HEAD": "1111\n",
    "worktree list --porcelain": WORKTREE_LIST,
    [`-C ${WT_A} status --porcelain --untracked-files=all`]: " M src/a.rs\n?? lint.log\n M Cargo.lock\n",
    "merge-base --is-ancestor aaaa 1111": "",
    [`-C ${WT_B} status --porcelain --untracked-files=all`]: "",
    "merge-base --is-ancestor bbbb 1111": false,
    "diff --name-only 1111...bbbb": "src/b.rs\nCargo.lock\n",
    "diff --name-only bbbb 1111 -- src/b.rs": "",
    [`-C ${WT_C} status --porcelain --untracked-files=all`]: "",
    "merge-base --is-ancestor cccc 1111": false,
    "diff --name-only 1111...cccc": "src/c.rs\n",
    "diff --name-only cccc 1111 -- src/c.rs": "src/c.rs\n",
  });
}

/**
 * Contract: parseWorktreeList yields each block holding a worktree path and a HEAD, and skips a bare block.
 * Arrange: porcelain with a main checkout, a detached worktree, and a bare repository block.
 * Act:     parseWorktreeList.
 * Assert:  the two entries with a HEAD, in order.
 */
test("parseWorktreeList yields each block with a worktree and a HEAD", () => {
  // Arrange
  const porcelain = "worktree /r\nHEAD 1\nbranch refs/heads/main\n\nworktree /r/w\nHEAD 2\ndetached\n\nworktree /bare\nbare\n";
  // Act
  const entries = parseWorktreeList(porcelain);
  // Assert
  assert.deepEqual(entries, [{ path: "/r", head: "1" }, { path: "/r/w", head: "2" }]);
}); // parseWorktreeList yields each block with a worktree and a HEAD

/**
 * Contract: parseStatus yields each change's status columns and path, taking a rename's new path and unquoting.
 * Arrange: a modified, an untracked, a renamed, and a quoted line, with a blank line.
 * Act:     parseStatus.
 * Assert:  four changes.
 */
test("parseStatus yields status and path for each change", () => {
  // Arrange
  const porcelain = ' M src/a.rs\n?? lint.log\nR  old.rs -> new.rs\n?? "a b.rs"\n\n';
  // Act
  const changes = parseStatus(porcelain);
  // Assert
  assert.deepEqual(changes, [
    { status: " M", path: "src/a.rs" },
    { status: "??", path: "lint.log" },
    { status: "R ", path: "new.rs" },
    { status: "??", path: "a b.rs" },
  ]);
}); // parseStatus yields status and path for each change

/**
 * Contract: isNoise is true for a receipt at the root and a lockfile anywhere, and false otherwise.
 * Arrange: a root receipt, a nested receipt name, a root and a nested lockfile, and a source file.
 * Act:     isNoise on each.
 * Assert:  true, false, true, true, false.
 */
test("isNoise matches root receipts and lockfiles", () => {
  // Arrange
  const files = ["lint.log", "pkg/lint.log", "Cargo.lock", "web/package-lock.json", "src/lib.rs"];
  // Act
  const results = files.map((file) => isNoise(file, RECEIPTS));
  // Assert
  assert.deepEqual(results, [true, false, true, true, false]);
}); // isNoise matches root receipts and lockfiles

/**
 * Contract: tailLines yields the last non-blank lines, trailing whitespace removed.
 * Arrange: text with blank lines and trailing spaces.
 * Act:     tailLines for two lines, and for more lines than the text holds.
 * Assert:  the last two lines; every non-blank line.
 */
test("tailLines yields the last non-blank lines", () => {
  // Arrange
  const text = "one\n\ntwo  \nthree\r\n\n";
  // Act
  const lastTwo = tailLines(text, 2);
  const all = tailLines(text, 10);
  // Assert
  assert.deepEqual(lastTwo, ["two", "three"]);
  assert.deepEqual(all, ["one", "two", "three"]);
}); // tailLines yields the last non-blank lines

/**
 * Contract: with no worktree requested, probe reports every worktree beneath worktreeRoot, in listed order:
 * changes without noise, landed by ancestry or by identical content, and the receipts present with their tails.
 * Arrange: a main checkout outside worktreeRoot; worktree a an ancestor with changes and a lint receipt;
 *          worktree b not an ancestor whose changed source matches HEAD; worktree c whose changed source differs.
 * Act:     probe with no requested paths.
 * Assert:  HEAD and the three worktree records.
 */
test("probe reports every worktree beneath worktreeRoot", () => {
  // Arrange
  const modified = new Date("2026-12-19T10:00:00.000Z");
  const readReceipt = fakeReceipts({ [path.join(WT_A, "lint.log")]: { modified, text: "a\nb\nc\nd\ne\nfinished\n" } });
  // Act
  const report = probe(ROOT, ".agent/worktrees", RECEIPTS, [], repoGit(), readReceipt);
  // Assert
  assert.deepEqual(report, {
    head: "1111",
    worktrees: [
      {
        path: ".agent/worktrees/a",
        exists: true,
        head: "aaaa",
        landed: true,
        changes: [{ status: " M", path: "src/a.rs" }],
        receipts: [{ file: "lint.log", modified: modified.toISOString(), tail: ["b", "c", "d", "e", "finished"] }],
      },
      { path: ".agent/worktrees/b", exists: true, head: "bbbb", landed: true, changes: [], receipts: [] },
      { path: ".agent/worktrees/c", exists: true, head: "cccc", landed: false, changes: [], receipts: [] },
    ],
  });
}); // probe reports every worktree beneath worktreeRoot

/**
 * Contract: with worktrees requested, probe reports each in requested order, and a path that is not a worktree
 * in scope as not existing.
 * Arrange: a request for worktree c, a missing worktree, and worktree a.
 * Act:     probe with those paths.
 * Assert:  three records in requested order, the missing one with exists false.
 */
test("probe reports requested worktrees in order, missing ones as not existing", () => {
  // Arrange
  const requested = [".agent/worktrees/c", ".agent/worktrees/gone", ".agent/worktrees/a"];
  // Act
  const report = probe(ROOT, ".agent/worktrees", RECEIPTS, requested, repoGit(), fakeReceipts({}));
  // Assert
  assert.deepEqual(
    report.worktrees.map((w) => [w.path, w.exists, w.landed]),
    [
      [".agent/worktrees/c", true, false],
      [".agent/worktrees/gone", false, null],
      [".agent/worktrees/a", true, true],
    ],
  );
  assert.deepEqual(report.worktrees[1], {
    path: ".agent/worktrees/gone",
    exists: false,
    head: null,
    landed: null,
    changes: [],
    receipts: [],
  });
}); // probe reports requested worktrees in order, missing ones as not existing

/**
 * Contract: probe throws where HEAD cannot be read.
 * Arrange: a git runner on which every command fails.
 * Act:     probe.
 * Assert:  it throws.
 */
test("probe throws where HEAD cannot be read", () => {
  // Arrange
  const git = fakeGit({});
  // Act and Assert
  assert.throws(() => probe(ROOT, ".agent/worktrees", RECEIPTS, [], git, fakeReceipts({})), /rev-parse HEAD/);
}); // probe throws where HEAD cannot be read
