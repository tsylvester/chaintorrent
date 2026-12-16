// Unit tests for the Claude Code scope guard adapter. Branch contract: ./scope-guard.interaction.spec.md
// Run: node --test .claude/hooks/scope-guard.test.mts  (Node 22.18+)

import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { classify, evaluate, projectDirOf, responseBody, targetsOf } from "./scope-guard.mts";

const PROJECT = path.resolve("/repo");
const POLICY_TEXT = JSON.stringify({
  roles: { refine: { read: ["docs/", ".cursor/commands/"], write: ["docs/planning/"] } },
});
const READ_POLICY = (_projectDir: string): string | null => POLICY_TEXT;
const READ_SETTINGS = (_projectDir: string): string | null => JSON.stringify({ worktreeRoot: ".agent/worktrees" });

function inProject(...segments: string[]): string {
  return path.join(PROJECT, ...segments);
}

function denyBody(reason: string): object {
  return {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: `Blocked by the repo's scope guard: ${reason}. Policy: ` +
        ".agent/scope-guard/policy.json; orchestrated runs: docs/agents/process/orchestration.md",
    },
  };
}

// --- targetsOf -----------------------------------------------------------------

/**
 * Contract: write tools and Read take file_path, else notebook_path, else path; blank values are skipped.
 * Arrange: an Edit with a file_path and a path, a NotebookEdit with a blank file_path and a notebook_path, a Read with only a path.
 * Act:     targetsOf on each.
 * Assert:  the file_path, the notebook_path, and the path.
 */
test("targetsOf reads file_path, then notebook_path, then path for write tools and Read", () => {
  // Arrange
  const cases: Array<[string, Record<string, unknown>]> = [
    ["Edit", { file_path: "a.rs", path: "b.rs" }],
    ["NotebookEdit", { file_path: " ", notebook_path: "n.ipynb" }],
    ["Read", { path: "docs/a.md" }],
  ];
  // Act
  const results = cases.map(([tool, input]) => targetsOf(tool, input));
  // Assert
  assert.deepEqual(results, [["a.rs"], ["n.ipynb"], ["docs/a.md"]]);
}); // targetsOf reads file_path, then notebook_path, then path for write tools and Read

/**
 * Contract: a file tool shaped as GitHub Copilot sends it names its target in path; a blank path names none.
 * Arrange: a Copilot edit, create, and view, sent as Edit, Write, and Read, each naming only a path; a Write with a blank path.
 * Act:     targetsOf on each.
 * Assert:  each path, and an empty list.
 */
test("targetsOf reads path for Copilot-shaped file tools", () => {
  // Arrange
  const cases: Array<[string, Record<string, unknown>]> = [
    ["Edit", { old_str: "a", new_str: "b", path: "Cargo.toml" }],
    ["Write", { path: "packages/p/src/lib.rs", file_text: "//! p\n" }],
    ["Read", { path: "I:\\repo\\docs\\planning\\a.md" }],
    ["Write", { path: " ", file_text: "//! p\n" }],
  ];
  // Act
  const results = cases.map(([tool, input]) => targetsOf(tool, input));
  // Assert
  assert.deepEqual(results, [["Cargo.toml"], ["packages/p/src/lib.rs"], ["I:\\repo\\docs\\planning\\a.md"], []]);
}); // targetsOf reads path for Copilot-shaped file tools

/**
 * Contract: search tools take path, else paths as a string or each non-blank string of an array; none names no target.
 * Arrange: a Grep with a path and paths, a Grep with a string paths, a Glob with an array paths holding a blank and a number,
 *          a Glob with a blank path, and a Glob with only a file_path.
 * Act:     targetsOf on each.
 * Assert:  the path, the string, the two non-blank strings, and two empty lists.
 */
test("targetsOf reads path, then paths, for search tools", () => {
  // Arrange
  const cases: Array<[string, Record<string, unknown>]> = [
    ["Grep", { path: "docs", paths: ["src"], pattern: "x" }],
    ["Grep", { paths: "docs/planning/a.md", pattern: "x" }],
    ["Glob", { paths: ["docs/agents", " ", 3, "docs/planning"], pattern: "*.md" }],
    ["Glob", { path: "  " }],
    ["Glob", { file_path: "docs/a.md" }],
  ];
  // Act
  const results = cases.map(([tool, input]) => targetsOf(tool, input));
  // Assert
  assert.deepEqual(results, [["docs"], ["docs/planning/a.md"], ["docs/agents", "docs/planning"], [], []]);
}); // targetsOf reads path, then paths, for search tools

// --- classify ------------------------------------------------------------------

/**
 * Contract: Write, Edit, MultiEdit, and NotebookEdit are writes labelled by tool.
 * Arrange: one record per write tool, each naming a file_path.
 * Act:     classify on each.
 * Assert:  one write per record, labelled by tool, targeting the path.
 */
test("classify reads the write tools as writes", () => {
  // Arrange
  const tools = ["Write", "Edit", "MultiEdit", "NotebookEdit"];
  // Act
  const results = tools.map((tool) => classify({ tool_name: tool, tool_input: { file_path: "a.rs" } }));
  // Assert
  assert.deepEqual(results, [
    [{ kind: "write", label: "Write", target: "a.rs" }],
    [{ kind: "write", label: "Edit", target: "a.rs" }],
    [{ kind: "write", label: "MultiEdit", target: "a.rs" }],
    [{ kind: "write", label: "NotebookEdit", target: "a.rs" }],
  ]);
}); // classify reads the write tools as writes

/**
 * Contract: Read, Grep, and Glob are reads labelled by tool, one per named path; a tool_input that is not an object names no target.
 * Arrange: a Read with a file_path, a Grep with a path, a Grep with two paths, and a Glob whose tool_input is a string.
 * Act:     classify on each.
 * Assert:  one read targeting the path, one targeting the path, two targeting each path, and one with no target.
 */
test("classify reads the read tools as reads, one per named path", () => {
  // Arrange
  const records = [
    { tool_name: "Read", tool_input: { file_path: "docs/a.md" } },
    { tool_name: "Grep", tool_input: { path: "docs" } },
    { tool_name: "Grep", tool_input: { paths: ["docs/a.md", "docs/b.md"] } },
    { tool_name: "Glob", tool_input: "{\"path\":\"docs\"}" },
  ];
  // Act
  const results = records.map((record) => classify(record));
  // Assert
  assert.deepEqual(results, [
    [{ kind: "read", label: "Read", target: "docs/a.md" }],
    [{ kind: "read", label: "Grep", target: "docs" }],
    [{ kind: "read", label: "Grep", target: "docs/a.md" }, { kind: "read", label: "Grep", target: "docs/b.md" }],
    [{ kind: "read", label: "Glob", target: null }],
  ]);
}); // classify reads the read tools as reads, one per named path

/**
 * Contract: any other tool, or none, is one call of another kind.
 * Arrange: a Bash record and a record naming no tool.
 * Act:     classify on each.
 * Assert:  kind other with the tool's label, and with an empty label.
 */
test("classify reads any other tool as another kind", () => {
  // Arrange
  const records = [{ tool_name: "Bash", tool_input: { command: "ls" } }, {}];
  // Act
  const results = records.map((record) => classify(record));
  // Assert
  assert.deepEqual(results, [
    [{ kind: "other", label: "Bash", target: null }],
    [{ kind: "other", label: "", target: null }],
  ]);
}); // classify reads any other tool as another kind

// --- projectDirOf --------------------------------------------------------------

/**
 * Contract: the project directory is a non-empty CLAUDE_PROJECT_DIR, else cwd, else "".
 * Arrange: a set variable, an empty variable with a cwd, and neither.
 * Act:     projectDirOf on each.
 * Assert:  "/k", "/d", and "".
 */
test("projectDirOf takes CLAUDE_PROJECT_DIR, then cwd", () => {
  // Arrange
  const cases: Array<[Record<string, unknown>, Record<string, string | undefined>]> = [
    [{ cwd: "/d" }, { CLAUDE_PROJECT_DIR: "/k" }],
    [{ cwd: "/d" }, { CLAUDE_PROJECT_DIR: "" }],
    [{}, {}],
  ];
  // Act
  const results = cases.map(([record, env]) => projectDirOf(record, env));
  // Assert
  assert.deepEqual(results, ["/k", "/d", ""]);
}); // projectDirOf takes CLAUDE_PROJECT_DIR, then cwd

// --- responseBody --------------------------------------------------------------

/**
 * Contract: an allow yields no response; a deny yields a PreToolUse deny carrying the denial message.
 * Arrange: an allow and a deny.
 * Act:     responseBody on each.
 * Assert:  null, and the whole deny body.
 */
test("responseBody is null for an allow and a PreToolUse deny otherwise", () => {
  // Arrange
  const deny = { allowed: false, reason: "the generate role may not read adapters" };
  // Act
  const allowBody = responseBody({ allowed: true, reason: "" });
  const denied = responseBody(deny);
  // Assert
  assert.equal(allowBody, null);
  assert.deepEqual(denied, denyBody("the generate role may not read adapters"));
}); // responseBody is null for an allow and a PreToolUse deny otherwise

// --- evaluate ------------------------------------------------------------------

/**
 * Contract: input that carries no role is the root session's, where the orchestrator runs, and yields no decision: unreadable input, empty input, and a call with no agent_type.
 * Arrange: a project directory; non-JSON input, empty input, a JSON array, and a Write with no agent_type.
 * Act:     evaluate each.
 * Assert:  null for all four.
 */
test("evaluate makes no decision for the root session", () => {
  // Arrange
  const env = { CLAUDE_PROJECT_DIR: PROJECT };
  const unroled = JSON.stringify({ tool_name: "Write", tool_input: { file_path: inProject("adapters", "x.rs") } });
  const raws = ["not json", "", "[]", unroled];
  // Act
  const results = raws.map((raw) => evaluate(raw, env, READ_POLICY, READ_SETTINGS, "linux"));
  // Assert
  assert.deepEqual(results, [null, null, null, null]);
}); // evaluate makes no decision for the root session

/**
 * Contract: in an orchestrated run, an unknown project directory is denied.
 * Arrange: input with agent_type refine and no cwd; no CLAUDE_PROJECT_DIR.
 * Act:     evaluate.
 * Assert:  the deny naming the unknown directory.
 */
test("evaluate denies when the project directory is unknown", () => {
  // Arrange
  const env = {};
  const raw = JSON.stringify({ agent_type: "refine", tool_name: "Read", tool_input: { file_path: "docs/a.md" } });
  // Act
  const result = evaluate(raw, env, READ_POLICY, READ_SETTINGS, "linux");
  // Assert
  assert.deepEqual(result, denyBody("the project directory is unknown"));
}); // evaluate denies when the project directory is unknown

/**
 * Contract: an orchestrated call is classified and decided by the engine for the trimmed agent_type.
 * Arrange: agent_type " refine "; an Edit of a planning file and an Edit of a research file.
 * Act:     evaluate each.
 * Assert:  null for the planning file; the deny naming the research file.
 */
test("evaluate decides an orchestrated call through the engine", () => {
  // Arrange
  const env = { CLAUDE_PROJECT_DIR: PROJECT };
  const edit = (target: string): string =>
    JSON.stringify({ agent_type: " refine ", tool_name: "Edit", tool_input: { file_path: target } });
  // Act
  const admitted = evaluate(edit(inProject("docs", "planning", "milestones.md")), env, READ_POLICY, READ_SETTINGS, "linux");
  const refused = evaluate(edit(inProject("docs", "research", "a.md")), env, READ_POLICY, READ_SETTINGS, "linux");
  // Assert
  assert.equal(admitted, null);
  assert.deepEqual(refused, denyBody("the refine role may not write docs/research/a.md"));
}); // evaluate decides an orchestrated call through the engine

/**
 * Contract: an orchestrated write naming its target in path, as GitHub Copilot sends it, is decided by the role's write list.
 * Arrange: agent_type refine; a Copilot-shaped Edit of a planning file and of a research file, each naming only a path.
 * Act:     evaluate each.
 * Assert:  null for the planning file; the deny naming the research file.
 */
test("evaluate decides a write that names its target in path through the engine", () => {
  // Arrange
  const env = { CLAUDE_PROJECT_DIR: PROJECT };
  const edit = (target: string): string =>
    JSON.stringify({ agent_type: "refine", tool_name: "Edit", tool_input: { old_str: "a", new_str: "b", path: target } });
  // Act
  const admitted = evaluate(edit(inProject("docs", "planning", "milestones.md")), env, READ_POLICY, READ_SETTINGS, "linux");
  const refused = evaluate(edit(inProject("docs", "research", "a.md")), env, READ_POLICY, READ_SETTINGS, "linux");
  // Assert
  assert.equal(admitted, null);
  assert.deepEqual(refused, denyBody("the refine role may not write docs/research/a.md"));
}); // evaluate decides a write that names its target in path through the engine

/**
 * Contract: Copilot-shaped reads naming their targets in path or paths are decided by the role's read list, not as root reads.
 * Arrange: agent_type refine; a view sent as Read with an absolute path, a grep sent as Grep with a string paths,
 *          and a glob sent as Glob with an array paths, each in docs.
 * Act:     evaluate each.
 * Assert:  null for all three.
 */
test("evaluate admits Copilot-shaped reads that name their targets in path or paths", () => {
  // Arrange
  const env = { CLAUDE_PROJECT_DIR: PROJECT };
  const raws = [
    { tool_name: "Read", tool_input: { path: inProject("docs", "planning", "system-architecture.md") } },
    { tool_name: "Grep", tool_input: { pattern: "^.{1001,}", paths: "docs/planning/system-architecture.md" } },
    { tool_name: "Glob", tool_input: { pattern: "*.md", paths: ["docs/agents", inProject("docs", "planning")] } },
  ].map((record) => JSON.stringify({ agent_type: "refine", ...record }));
  // Act
  const results = raws.map((raw) => evaluate(raw, env, READ_POLICY, READ_SETTINGS, "linux"));
  // Assert
  assert.deepEqual(results, [null, null, null]);
}); // evaluate admits Copilot-shaped reads that name their targets in path or paths

/**
 * Contract: a call naming several paths is admitted only when every path is; the first refused path decides the deny.
 * Arrange: agent_type refine; a Grep whose paths hold a docs path, an adapters path, and a src path.
 * Act:     evaluate.
 * Assert:  the deny naming the adapters path.
 */
test("evaluate denies a call naming several paths when any path is refused", () => {
  // Arrange
  const env = { CLAUDE_PROJECT_DIR: PROJECT };
  const raw = JSON.stringify({
    agent_type: "refine",
    tool_name: "Grep",
    tool_input: { pattern: "x", paths: ["docs", "adapters", "src"] },
  });
  // Act
  const result = evaluate(raw, env, READ_POLICY, READ_SETTINGS, "linux");
  // Assert
  assert.deepEqual(result, denyBody("the refine role may not read adapters"));
}); // evaluate denies a call naming several paths when any path is refused

/**
 * Contract: a read naming no path in any key reads from the project root, which a listed read scope refuses.
 * Arrange: agent_type refine; a Grep with only a pattern.
 * Act:     evaluate.
 * Assert:  the deny naming the project root.
 */
test("evaluate denies a read that names no path as a project-root read", () => {
  // Arrange
  const env = { CLAUDE_PROJECT_DIR: PROJECT };
  const raw = JSON.stringify({ agent_type: "refine", tool_name: "Grep", tool_input: { pattern: "x" } });
  // Act
  const result = evaluate(raw, env, READ_POLICY, READ_SETTINGS, "linux");
  // Assert
  assert.deepEqual(result, denyBody("the refine role may not read the project root"));
}); // evaluate denies a read that names no path as a project-root read

/**
 * Contract: the settings reader's worktree root is handed to the engine, so a write beneath a worktree is judged within it.
 * Arrange: agent_type refine; an Edit of a planning file beneath a worktree; the settings reader, and one returning null.
 * Act:     evaluate with each.
 * Assert:  null with the settings; the deny naming the full path with none.
 */
test("evaluate judges a write beneath a worktree by the settings reader's root", () => {
  // Arrange
  const env = { CLAUDE_PROJECT_DIR: PROJECT };
  const target = inProject(".agent", "worktrees", "unit", "docs", "planning", "milestones.md");
  const raw = JSON.stringify({ agent_type: "refine", tool_name: "Edit", tool_input: { file_path: target } });
  const noSettings = (_projectDir: string): string | null => null;
  // Act
  const admitted = evaluate(raw, env, READ_POLICY, READ_SETTINGS, "linux");
  const refused = evaluate(raw, env, READ_POLICY, noSettings, "linux");
  // Assert
  assert.equal(admitted, null);
  assert.deepEqual(
    refused,
    denyBody("the refine role may not write .agent/worktrees/unit/docs/planning/milestones.md"),
  );
}); // evaluate judges a write beneath a worktree by the settings reader's root
