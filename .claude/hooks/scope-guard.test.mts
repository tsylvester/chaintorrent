// Unit tests for the Claude Code scope guard adapter. Branch contract: ./scope-guard.interaction.spec.md
// Run: node --test .claude/hooks/scope-guard.test.mts  (Node 22.18+)

import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { classify, evaluate, projectDirOf, responseBody, targetOf } from "./scope-guard.mts";

const PROJECT = path.resolve("/repo");
const POLICY_TEXT = JSON.stringify({
  roles: { generate: { read: ["docs/", ".cursor/commands/"], write: ["$AGENT_WRITE_PATHS"] } },
});
const READ_POLICY = (_projectDir: string): string | null => POLICY_TEXT;

function inProject(...segments: string[]): string {
  return path.join(PROJECT, ...segments);
}

function denyBody(reason: string): object {
  return {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: `Blocked by the repo's scope guard: ${reason}. Policy: ` +
        ".agent/scope-guard/policy.json; orchestrated runs: docs/agents/orchestration.md",
    },
  };
}

// --- targetOf ------------------------------------------------------------------

/**
 * Contract: write tools and Read take file_path, else notebook_path; blank values are skipped.
 * Arrange: an Edit with a file_path, a NotebookEdit with a blank file_path and a notebook_path, a Read with neither.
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
 * Contract: with no role set, no decision is made, even for unreadable or empty input.
 * Arrange: an environment with no AGENT_ROLE; non-JSON input and empty input.
 * Act:     evaluate each.
 * Assert:  null for both.
 */
test("evaluate makes no decision outside an orchestrated run", () => {
  // Arrange
  const env = {};
  const raws = ["not json", ""];
  // Act
  const results = raws.map((raw) => evaluate(raw, env, READ_POLICY, "linux"));
  // Assert
  assert.deepEqual(results, [null, null]);
}); // evaluate makes no decision outside an orchestrated run

/**
 * Contract: in an orchestrated run, input that is not a JSON object is denied.
 * Arrange: a role; a JSON array and empty input.
 * Act:     evaluate each.
 * Assert:  each is the deny naming the unreadable call.
 */
test("evaluate denies a tool call it cannot read", () => {
  // Arrange
  const env = { AGENT_ROLE: "generate", CLAUDE_PROJECT_DIR: PROJECT };
  const raws = ["[]", ""];
  // Act
  const results = raws.map((raw) => evaluate(raw, env, READ_POLICY, "linux"));
  // Assert
  assert.deepEqual(results, [
    denyBody("the tool call could not be read"),
    denyBody("the tool call could not be read"),
  ]);
}); // evaluate denies a tool call it cannot read

/**
 * Contract: in an orchestrated run, an unknown project directory is denied.
 * Arrange: a role, no CLAUDE_PROJECT_DIR, and input with no cwd.
 * Act:     evaluate.
 * Assert:  the deny naming the unknown directory.
 */
test("evaluate denies when the project directory is unknown", () => {
  // Arrange
  const env = { AGENT_ROLE: "generate" };
  const raw = JSON.stringify({ tool_name: "Read", tool_input: { file_path: "docs/a.md" } });
  // Act
  const result = evaluate(raw, env, READ_POLICY, "linux");
  // Assert
  assert.deepEqual(result, denyBody("the project directory is unknown"));
}); // evaluate denies when the project directory is unknown

/**
 * Contract: an orchestrated call is classified and decided by the engine for the trimmed role.
 * Arrange: role " generate " with a handed workplan file; an Edit of it and an Edit of another file.
 * Act:     evaluate each.
 * Assert:  null for the handed file; the deny naming the other file.
 */
test("evaluate decides an orchestrated call through the engine", () => {
  // Arrange
  const env = { AGENT_ROLE: " generate ", AGENT_WRITE_PATHS: "[\"docs/workplans/m/u.md\"]", CLAUDE_PROJECT_DIR: PROJECT };
  const edit = (target: string): string => JSON.stringify({ tool_name: "Edit", tool_input: { file_path: target } });
  // Act
  const admitted = evaluate(edit(inProject("docs", "workplans", "m", "u.md")), env, READ_POLICY, "linux");
  const refused = evaluate(edit(inProject("docs", "workplans", "m", "v.md")), env, READ_POLICY, "linux");
  // Assert
  assert.equal(admitted, null);
  assert.deepEqual(refused, denyBody("the generate role may not write docs/workplans/m/v.md"));
}); // evaluate decides an orchestrated call through the engine
