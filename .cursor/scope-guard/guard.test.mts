// Unit tests for the Cursor scope guard adapter. Branch contract: ./interaction.spec.md
// Run: node --test .cursor/scope-guard/guard.test.mts  (Node 22.18+)

import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { classify, evaluate, pathIn, projectDirOf, responseBody, toolInputOf } from "./guard.mts";

const PROJECT = path.resolve("/repo");
const POLICY_TEXT = JSON.stringify({
  roles: { refine: { read: ["docs/", ".cursor/commands/"], write: ["docs/planning/"] } },
});
const READ_POLICY = (_projectDir: string): string | null => POLICY_TEXT;
const READ_SETTINGS = (_projectDir: string): string | null => JSON.stringify({ worktreeRoot: ".agent/worktrees" });
const DENY_MESSAGE = "Blocked by the repo's scope guard: the refine role may not read adapters. Policy: " +
  ".agent/scope-guard/policy.json; orchestrated runs: docs/agents/process/orchestration.md";

function inProject(...segments: string[]): string {
  return path.join(PROJECT, ...segments);
}

// --- toolInputOf, pathIn ---------------------------------------------------------

/**
 * Contract: an object tool_input is returned; a string holding a JSON object is parsed; anything else is {}.
 * Arrange: an object input, a JSON-object string, a non-JSON string, and a number.
 * Act:     toolInputOf on each record.
 * Assert:  the object, the parsed object, {}, and {}.
 */
test("toolInputOf reads an object, parses a JSON string, and otherwise returns empty", () => {
  // Arrange
  const records = [
    { tool_input: { path: "docs" } },
    { tool_input: "{\"path\":\"docs\"}" },
    { tool_input: "not json" },
    { tool_input: 4 },
  ];
  // Act
  const results = records.map((record) => toolInputOf(record));
  // Assert
  assert.deepEqual(results, [{ path: "docs" }, { path: "docs" }, {}, {}]);
}); // toolInputOf reads an object, parses a JSON string, and otherwise returns empty

/**
 * Contract: the first non-blank string among the path keys, in order, is the path; none yields null.
 * Arrange: an input with a blank file_path and a path; an input with only target_directory; an input with none.
 * Act:     pathIn on each.
 * Assert:  the path value, the target_directory value, and null.
 */
test("pathIn returns the first non-blank path key in order", () => {
  // Arrange
  const inputs = [
    { file_path: " ", path: "docs/a.md", target_file: "docs/b.md" },
    { target_directory: "docs" },
    { pattern: "x" },
  ];
  // Act
  const results = inputs.map((input) => pathIn(input));
  // Assert
  assert.deepEqual(results, ["docs/a.md", "docs", null]);
}); // pathIn returns the first non-blank path key in order

// --- classify ------------------------------------------------------------------

/**
 * Contract: beforeReadFile is a read of its file_path, or of no target when file_path is not a string.
 * Arrange: a beforeReadFile record with a file_path, and one without.
 * Act:     classify on each.
 * Assert:  a read targeting the path, and a read with a null target.
 */
test("classify reads beforeReadFile as a read of its file_path", () => {
  // Arrange
  const withPath = { hook_event_name: "beforeReadFile", file_path: "/repo/docs/a.md" };
  const withoutPath = { hook_event_name: "beforeReadFile" };
  // Act
  const results = [classify(withPath), classify(withoutPath)];
  // Assert
  assert.deepEqual(results, [
    { kind: "read", label: "Read", target: "/repo/docs/a.md" },
    { kind: "read", label: "Read", target: null },
  ]);
}); // classify reads beforeReadFile as a read of its file_path

/**
 * Contract: Write and Delete are writes of the path their input names.
 * Arrange: a Write naming a file_path and a Delete naming a path in a JSON string.
 * Act:     classify on each.
 * Assert:  writes labelled by tool, targeting those paths.
 */
test("classify reads Write and Delete as writes", () => {
  // Arrange
  const write = { hook_event_name: "preToolUse", tool_name: "Write", tool_input: { file_path: "a.rs" } };
  const remove = { hook_event_name: "preToolUse", tool_name: "Delete", tool_input: "{\"path\":\"b.rs\"}" };
  // Act
  const results = [classify(write), classify(remove)];
  // Assert
  assert.deepEqual(results, [
    { kind: "write", label: "Write", target: "a.rs" },
    { kind: "write", label: "Delete", target: "b.rs" },
  ]);
}); // classify reads Write and Delete as writes

/**
 * Contract: Grep is a read of the path its input names.
 * Arrange: a Grep naming a path.
 * Act:     classify.
 * Assert:  a read labelled Grep targeting that path.
 */
test("classify reads Grep as a read", () => {
  // Arrange
  const record = { hook_event_name: "preToolUse", tool_name: "Grep", tool_input: { path: "docs" } };
  // Act
  const result = classify(record);
  // Assert
  assert.deepEqual(result, { kind: "read", label: "Grep", target: "docs" });
}); // classify reads Grep as a read

/**
 * Contract: any other tool is a call of another kind.
 * Arrange: a Shell preToolUse record.
 * Act:     classify.
 * Assert:  kind other, labelled Shell, no target.
 */
test("classify reads any other tool as another kind", () => {
  // Arrange
  const record = { hook_event_name: "preToolUse", tool_name: "Shell", tool_input: { command: "ls" } };
  // Act
  const result = classify(record);
  // Assert
  assert.deepEqual(result, { kind: "other", label: "Shell", target: null });
}); // classify reads any other tool as another kind

// --- projectDirOf --------------------------------------------------------------

/**
 * Contract: the project directory is the first of CURSOR_PROJECT_DIR, CLAUDE_PROJECT_DIR, workspace_roots[0], cwd, else "".
 * Arrange: five cases, each removing the source before it.
 * Act:     projectDirOf on each.
 * Assert:  "/c", "/k", "/w", "/d", and "".
 */
test("projectDirOf takes the first available source in order", () => {
  // Arrange
  const record = { workspace_roots: ["/w"], cwd: "/d" };
  const cases: Array<[Record<string, unknown>, Record<string, string | undefined>]> = [
    [record, { CURSOR_PROJECT_DIR: "/c", CLAUDE_PROJECT_DIR: "/k" }],
    [record, { CURSOR_PROJECT_DIR: "", CLAUDE_PROJECT_DIR: "/k" }],
    [record, {}],
    [{ workspace_roots: [], cwd: "/d" }, {}],
    [{}, {}],
  ];
  // Act
  const results = cases.map(([input, env]) => projectDirOf(input, env));
  // Assert
  assert.deepEqual(results, ["/c", "/k", "/w", "/d", ""]);
}); // projectDirOf takes the first available source in order

// --- responseBody --------------------------------------------------------------

/**
 * Contract: an allow is permission allow; a deny on beforeReadFile carries user_message only; elsewhere also agent_message.
 * Arrange: an allow, and a deny for each event kind.
 * Act:     responseBody on each.
 * Assert:  the allow body; the read deny has no agent_message; the tool deny's agent_message equals its user_message.
 */
test("responseBody shapes allow and deny for each event", () => {
  // Arrange
  const deny = { allowed: false, reason: "the refine role may not read adapters" };
  // Act
  const allowBody = responseBody("preToolUse", { allowed: true, reason: "" });
  const readBody = responseBody("beforeReadFile", deny);
  const toolBody = responseBody("preToolUse", deny);
  // Assert
  assert.deepEqual(allowBody, { permission: "allow" });
  assert.deepEqual(readBody, { permission: "deny", user_message: DENY_MESSAGE });
  assert.deepEqual(toolBody, { permission: "deny", user_message: DENY_MESSAGE, agent_message: DENY_MESSAGE });
}); // responseBody shapes allow and deny for each event

// --- evaluate ------------------------------------------------------------------

/**
 * Contract: with no role set, the session is the root session, where the orchestrator runs, and every call is allowed, even unreadable input.
 * Arrange: an environment with a blank AGENT_ROLE; non-JSON input and empty input.
 * Act:     evaluate each.
 * Assert:  permission allow for both.
 */
test("evaluate allows everything for the root session", () => {
  // Arrange
  const env = { AGENT_ROLE: " " };
  const raws = ["not json", ""];
  // Act
  const results = raws.map((raw) => evaluate(raw, env, READ_POLICY, READ_SETTINGS, "linux"));
  // Assert
  assert.deepEqual(results, [{ permission: "allow" }, { permission: "allow" }]);
}); // evaluate allows everything for the root session

/**
 * Contract: in an orchestrated run, input that is not an object with a hook event name is denied.
 * Arrange: a role; input that is not JSON, empty input, and JSON naming no event.
 * Act:     evaluate each.
 * Assert:  each is a deny whose message names the unreadable input.
 */
test("evaluate denies input it cannot read", () => {
  // Arrange
  const env = { AGENT_ROLE: "refine", CURSOR_PROJECT_DIR: PROJECT };
  const raws = ["not json", "", "{\"tool_name\":\"Write\"}"];
  // Act
  const results = raws.map((raw) => evaluate(raw, env, READ_POLICY, READ_SETTINGS, "linux"));
  // Assert
  for (const result of results) {
    assert.equal(result.permission, "deny");
    assert.match(String(result.agent_message), /the hook input could not be read/);
  }
}); // evaluate denies input it cannot read

/**
 * Contract: in an orchestrated run, an unknown project directory is denied.
 * Arrange: a role, no directory variables, and input naming no root or cwd.
 * Act:     evaluate.
 * Assert:  a deny whose message names the unknown directory.
 */
test("evaluate denies when the project directory is unknown", () => {
  // Arrange
  const env = { AGENT_ROLE: "refine" };
  const raw = JSON.stringify({ hook_event_name: "preToolUse", tool_name: "Grep", tool_input: { path: "docs" } });
  // Act
  const result = evaluate(raw, env, READ_POLICY, READ_SETTINGS, "linux");
  // Assert
  assert.equal(result.permission, "deny");
  assert.match(String(result.agent_message), /the project directory is unknown/);
}); // evaluate denies when the project directory is unknown

/**
 * Contract: an orchestrated call is classified and decided by the engine for the trimmed role, then shaped for its event.
 * Arrange: role " refine "; a write to a planning file, a write to a research file, and a read outside docs.
 * Act:     evaluate each.
 * Assert:  allow; a tool deny naming the research file; a read deny without agent_message naming the source file.
 */
test("evaluate decides an orchestrated call through the engine", () => {
  // Arrange
  const env = { AGENT_ROLE: " refine ", CURSOR_PROJECT_DIR: PROJECT };
  const write = (target: string): string =>
    JSON.stringify({ hook_event_name: "preToolUse", tool_name: "Write", tool_input: { file_path: target } });
  const read = JSON.stringify({ hook_event_name: "beforeReadFile", file_path: inProject("adapters", "x.rs") });
  // Act
  const admitted = evaluate(write(inProject("docs", "planning", "milestones.md")), env, READ_POLICY, READ_SETTINGS, "linux");
  const refused = evaluate(write(inProject("docs", "research", "a.md")), env, READ_POLICY, READ_SETTINGS, "linux");
  const refusedRead = evaluate(read, env, READ_POLICY, READ_SETTINGS, "linux");
  // Assert
  assert.deepEqual(admitted, { permission: "allow" });
  assert.match(String(refused.agent_message), /the refine role may not write docs\/research\/a\.md/);
  assert.equal(refusedRead.agent_message, undefined);
  assert.match(String(refusedRead.user_message), /the refine role may not read adapters\/x\.rs/);
}); // evaluate decides an orchestrated call through the engine

/**
 * Contract: the settings reader's worktree root is handed to the engine, so a write beneath a worktree is judged within it.
 * Arrange: role refine; a write to a planning file beneath a worktree; the settings reader, and one returning null.
 * Act:     evaluate with each.
 * Assert:  allow with the settings; a deny naming the full path with none.
 */
test("evaluate judges a write beneath a worktree by the settings reader's root", () => {
  // Arrange
  const env = { AGENT_ROLE: "refine", CURSOR_PROJECT_DIR: PROJECT };
  const target = inProject(".agent", "worktrees", "unit", "docs", "planning", "milestones.md");
  const raw = JSON.stringify({ hook_event_name: "preToolUse", tool_name: "Write", tool_input: { file_path: target } });
  const noSettings = (_projectDir: string): string | null => null;
  // Act
  const admitted = evaluate(raw, env, READ_POLICY, READ_SETTINGS, "linux");
  const refused = evaluate(raw, env, READ_POLICY, noSettings, "linux");
  // Assert
  assert.deepEqual(admitted, { permission: "allow" });
  assert.match(String(refused.agent_message), /may not write \.agent\/worktrees\/unit\/docs\/planning\/milestones\.md/);
}); // evaluate judges a write beneath a worktree by the settings reader's root
