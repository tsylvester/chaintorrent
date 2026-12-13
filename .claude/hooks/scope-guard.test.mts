// Unit tests for the Claude Code scope guard adapter. Branch contract: ./scope-guard.interaction.spec.md
// Run: node --test .claude/hooks/scope-guard.test.mts  (Node 22.18+)

import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { classify, evaluate, projectDirOf, responseBody, targetOf } from "./scope-guard.mts";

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

// --- targetOf ------------------------------------------------------------------

/**
 * Contract: write tools and Read take file_path, else notebook_path, ahead of path; blank values are skipped; Read never takes path.
 * Arrange: an Edit with a file_path and a path, a NotebookEdit with a blank file_path and a notebook_path, a Read with only a path.
 * Act:     targetOf on each.
 * Assert:  the file_path, the notebook_path, and null.
 */
test("targetOf reads file_path then notebook_path for write tools and Read", () => {
  // Arrange
  const cases: Array<[string, Record<string, unknown>]> = [
    ["Edit", { file_path: "a.rs", path: "b.rs" }],
    ["NotebookEdit", { file_path: " ", notebook_path: "n.ipynb" }],
    ["Read", { path: "docs" }],
  ];
  // Act
  const results = cases.map(([tool, input]) => targetOf(tool, input));
  // Assert
  assert.deepEqual(results, ["a.rs", "n.ipynb", null]);
}); // targetOf reads file_path then notebook_path for write tools and Read

/**
 * Contract: a write tool with no file_path or notebook_path takes path, as GitHub Copilot names it; a blank path is null.
 * Arrange: an Edit and a Write shaped as Copilot sends them, each naming only a path, and a Write with a blank path.
 * Act:     targetOf on each.
 * Assert:  the Edit's path, the Write's path, and null.
 */
test("targetOf reads path for write tools after file_path and notebook_path", () => {
  // Arrange
  const cases: Array<[string, Record<string, unknown>]> = [
    ["Edit", { old_str: "a", new_str: "b", path: "Cargo.toml" }],
    ["Write", { path: "packages/p/src/lib.rs", file_text: "//! p\n" }],
    ["Write", { path: " ", file_text: "//! p\n" }],
  ];
  // Act
  const results = cases.map(([tool, input]) => targetOf(tool, input));
  // Assert
  assert.deepEqual(results, ["Cargo.toml", "packages/p/src/lib.rs", null]);
}); // targetOf reads path for write tools after file_path and notebook_path

/**
 * Contract: other tools take path; a missing or blank path is null.
 * Arrange: a Grep with a path, a Glob with a blank path, and a Glob with only a file_path.
 * Act:     targetOf on each.
 * Assert:  the path, null, and null.
 */
test("targetOf reads path for other tools", () => {
  // Arrange
  const cases: Array<[string, Record<string, unknown>]> = [
    ["Grep", { path: "docs", pattern: "x" }],
    ["Glob", { path: "  " }],
    ["Glob", { file_path: "docs/a.md" }],
  ];
  // Act
  const results = cases.map(([tool, input]) => targetOf(tool, input));
  // Assert
  assert.deepEqual(results, ["docs", null, null]);
}); // targetOf reads path for other tools

// --- classify ------------------------------------------------------------------

/**
 * Contract: Write, Edit, MultiEdit, and NotebookEdit are writes labelled by tool.
 * Arrange: one record per write tool, each naming a file_path.
 * Act:     classify on each.
 * Assert:  writes labelled by tool, targeting the path.
 */
test("classify reads the write tools as writes", () => {
  // Arrange
  const tools = ["Write", "Edit", "MultiEdit", "NotebookEdit"];
  // Act
  const results = tools.map((tool) => classify({ tool_name: tool, tool_input: { file_path: "a.rs" } }));
  // Assert
  assert.deepEqual(results, [
    { kind: "write", label: "Write", target: "a.rs" },
    { kind: "write", label: "Edit", target: "a.rs" },
    { kind: "write", label: "MultiEdit", target: "a.rs" },
    { kind: "write", label: "NotebookEdit", target: "a.rs" },
  ]);
}); // classify reads the write tools as writes

/**
 * Contract: Read, Grep, and Glob are reads labelled by tool; a tool_input that is not an object names no target.
 * Arrange: a Read with a file_path, a Grep with a path, and a Glob whose tool_input is a string.
 * Act:     classify on each.
 * Assert:  reads targeting the path, the path, and null.
 */
test("classify reads the read tools as reads", () => {
  // Arrange
  const records = [
    { tool_name: "Read", tool_input: { file_path: "docs/a.md" } },
    { tool_name: "Grep", tool_input: { path: "docs" } },
    { tool_name: "Glob", tool_input: "{\"path\":\"docs\"}" },
  ];
  // Act
  const results = records.map((record) => classify(record));
  // Assert
  assert.deepEqual(results, [
    { kind: "read", label: "Read", target: "docs/a.md" },
    { kind: "read", label: "Grep", target: "docs" },
    { kind: "read", label: "Glob", target: null },
  ]);
}); // classify reads the read tools as reads

/**
 * Contract: any other tool, or none, is a call of another kind.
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
    { kind: "other", label: "Bash", target: null },
    { kind: "other", label: "", target: null },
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
