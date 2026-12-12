// Unit tests for the Cursor terminal guard adapter. Branch contract: ./interaction.spec.md
// Run: node --test .cursor/terminal-guard/guard.test.mts  (Node 22.18+)

import { test } from "node:test";
import assert from "node:assert/strict";
import { DENIAL } from "../../.agent/terminal-guard/engine.mts";
import { commandOf, evaluate, responseBody } from "./guard.mts";

const ALLOWLIST_TEXT = JSON.stringify({
  allow: ["cargo check"],
  root: ["cargo test", "git add --"],
});

const SETTINGS_TEXT = JSON.stringify({ worktreeRoot: "wt" });

const DENIED = { continue: true, permission: "deny", agentMessage: DENIAL };
const PERMITTED = { permission: "allow" };

// --- commandOf -----------------------------------------------------------------

/**
 * Contract: the command is a string command, else a string tool_input.command, else "".
 * Arrange: a top-level command, a nested command, a numeric command, and neither.
 * Act:     commandOf on each.
 * Assert:  both commands, then "" twice.
 */
test("commandOf reads command, then tool_input.command", () => {
  // Arrange
  const records = [
    { command: "cargo check", tool_input: { command: "cargo test" } },
    { tool_input: { command: "cargo test" } },
    { command: 7 },
    {},
  ];
  // Act
  const results = records.map((record) => commandOf(record));
  // Assert
  assert.deepEqual(results, ["cargo check", "cargo test", "", ""]);
}); // commandOf reads command, then tool_input.command

// --- responseBody --------------------------------------------------------------

/**
 * Contract: a permit is permission allow; a refusal is a deny that continues the agent with the denial.
 * Arrange: a permit and a refusal.
 * Act:     responseBody on each.
 * Assert:  the permitted body and the denied body.
 */
test("responseBody shapes a permit and a refusal", () => {
  // Arrange
  const decisions = [true, false];
  // Act
  const results = decisions.map((allowed) => responseBody(allowed));
  // Assert
  assert.deepEqual(results, [PERMITTED, DENIED]);
}); // responseBody shapes a permit and a refusal

// --- evaluate ------------------------------------------------------------------

/**
 * Contract: input that cannot be read is no command, and is denied.
 * Arrange: text that is not JSON, empty input, and a JSON array.
 * Act:     evaluate each.
 * Assert:  the denied body for each.
 */
test("evaluate denies input it cannot read", () => {
  // Arrange
  const raws = ["not json", "", "[]"];
  // Act
  const results = raws.map((raw) => evaluate(raw, ALLOWLIST_TEXT, SETTINGS_TEXT));
  // Assert
  assert.deepEqual(results, [DENIED, DENIED, DENIED]);
}); // evaluate denies input it cannot read

/**
 * Contract: an unreadable allowlist denies every command.
 * Arrange: an allow entry's command and a null allowlist text.
 * Act:     evaluate.
 * Assert:  the denied body.
 */
test("evaluate denies every command when the allowlist cannot be read", () => {
  // Arrange
  const raw = JSON.stringify({ command: "cargo check" });
  // Act
  const result = evaluate(raw, null, SETTINGS_TEXT);
  // Assert
  assert.deepEqual(result, DENIED);
}); // evaluate denies every command when the allowlist cannot be read

/**
 * Contract: every command is decided as the root session's, whatever the input carries: allow and root entries are admitted; others are not.
 * Arrange: an allow entry's command, a root entry's command sent with an agent_type field, and an unlisted command.
 * Act:     evaluate each.
 * Assert:  permitted, permitted, denied.
 */
test("evaluate admits the allow and root entries to every command", () => {
  // Arrange
  const raws = [
    JSON.stringify({ command: "cargo check" }),
    JSON.stringify({ command: "cargo test", agent_type: "implement" }),
    JSON.stringify({ command: "git push" }),
  ];
  // Act
  const results = raws.map((raw) => evaluate(raw, ALLOWLIST_TEXT, SETTINGS_TEXT));
  // Assert
  assert.deepEqual(results, [PERMITTED, PERMITTED, DENIED]);
}); // evaluate admits the allow and root entries to every command

/**
 * Contract: the settings text's worktree root decides whether a git command's worktree location is removed; unreadable settings remove none.
 * Arrange: a root git command located in a worktree beneath the root.
 * Act:     evaluate it with the settings text, with a null settings text, and with settings holding no worktree root.
 * Assert:  permitted, denied, denied.
 */
test("evaluate judges a git command in a worktree by the settings' worktree root", () => {
  // Arrange
  const raw = JSON.stringify({ command: "git -C wt/unit add -- src/lib.rs" });
  // Act
  const results = [
    evaluate(raw, ALLOWLIST_TEXT, SETTINGS_TEXT),
    evaluate(raw, ALLOWLIST_TEXT, null),
    evaluate(raw, ALLOWLIST_TEXT, "{\"loopBound\":3}"),
  ];
  // Assert
  assert.deepEqual(results, [PERMITTED, DENIED, DENIED]);
}); // evaluate judges a git command in a worktree by the settings' worktree root
