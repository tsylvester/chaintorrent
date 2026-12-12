// Unit tests for the Claude Code terminal guard adapter. Branch contract: ./interaction.spec.md
// Run: node --test .claude/terminal-guard/guard.test.mts  (Node 22.18+)

import { test } from "node:test";
import assert from "node:assert/strict";
import { DENIAL } from "../../.agent/terminal-guard/engine.mts";
import { commandOf, evaluate, outcomeOf } from "./guard.mts";

const ALLOWLIST_TEXT = JSON.stringify({
  allow: ["cargo check"],
  root: ["cargo test", "git add --"],
});

const SETTINGS_TEXT = JSON.stringify({ worktreeRoot: "wt" });

const DENIED = {
  exitCode: 2,
  stdout: JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: DENIAL,
    },
  }),
  stderr: DENIAL + "\n",
};
const PERMITTED = { exitCode: 0, stdout: "", stderr: "" };

function bash(command: string, agentType?: string): string {
  const record: Record<string, unknown> = { tool_name: "Bash", tool_input: { command } };
  if (agentType !== undefined) record.agent_type = agentType;
  return JSON.stringify(record);
}

// --- commandOf -----------------------------------------------------------------

/**
 * Contract: the command is tool_input.command when it is a string; anything else is "".
 * Arrange: a string command, a numeric command, a tool_input that is a string, and no tool_input.
 * Act:     commandOf on each.
 * Assert:  the command, then "" three times.
 */
test("commandOf reads tool_input.command when it is a string", () => {
  // Arrange
  const records = [
    { tool_input: { command: "cargo check" } },
    { tool_input: { command: 7 } },
    { tool_input: "cargo check" },
    {},
  ];
  // Act
  const results = records.map((record) => commandOf(record));
  // Assert
  assert.deepEqual(results, ["cargo check", "", "", ""]);
}); // commandOf reads tool_input.command when it is a string

// --- outcomeOf -----------------------------------------------------------------

/**
 * Contract: a permit exits 0 with no output; a refusal exits 2 with the denial on stderr and a PreToolUse deny on stdout.
 * Arrange: a permit and a refusal.
 * Act:     outcomeOf on each.
 * Assert:  the permitted outcome and the whole denied outcome.
 */
test("outcomeOf is silent for a permit and carries both deny signals for a refusal", () => {
  // Arrange
  const decisions = [true, false];
  // Act
  const results = decisions.map((allowed) => outcomeOf(allowed));
  // Assert
  assert.deepEqual(results, [PERMITTED, DENIED]);
}); // outcomeOf is silent for a permit and carries both deny signals for a refusal

// --- evaluate ------------------------------------------------------------------

/**
 * Contract: input that cannot be read is no command, and is denied.
 * Arrange: text that is not JSON, empty input, and a JSON array.
 * Act:     evaluate each.
 * Assert:  the denied outcome for each.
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
 * Contract: an unreadable or malformed allowlist denies every command.
 * Arrange: an allow entry's command; a null allowlist text and one that is not an allowlist.
 * Act:     evaluate with each.
 * Assert:  the denied outcome for both.
 */
test("evaluate denies every command when the allowlist cannot be read", () => {
  // Arrange
  const raw = bash("cargo check");
  // Act
  const results = [evaluate(raw, null, SETTINGS_TEXT), evaluate(raw, "{\"allow\":\"cargo check\"}", SETTINGS_TEXT)];
  // Assert
  assert.deepEqual(results, [DENIED, DENIED]);
}); // evaluate denies every command when the allowlist cannot be read

/**
 * Contract: input with no agent_type is the root session, admitted the root entries; a blank agent_type is no role; any agent_type is a dispatched run, admitted the allow entries alone.
 * Arrange: "cargo test" with no agent_type, with a blank agent_type, as implement, and as orchestrate; "cargo check" as implement.
 * Act:     evaluate each.
 * Assert:  permitted, permitted, denied, denied, permitted.
 */
test("evaluate admits the root entries to input that carries no agent_type", () => {
  // Arrange
  const raws = [
    bash("cargo test"),
    bash("cargo test", "  "),
    bash("cargo test", "implement"),
    bash("cargo test", " orchestrate "),
    bash("cargo check", "implement"),
  ];
  // Act
  const results = raws.map((raw) => evaluate(raw, ALLOWLIST_TEXT, SETTINGS_TEXT));
  // Assert
  assert.deepEqual(results, [PERMITTED, PERMITTED, DENIED, DENIED, PERMITTED]);
}); // evaluate admits the root entries to input that carries no agent_type

/**
 * Contract: the settings text's worktree root decides whether a git command's worktree location is removed; unreadable settings remove none.
 * Arrange: a root git command located in a worktree beneath the root, for the root session.
 * Act:     evaluate it with the settings text, with a null settings text, and with settings holding no worktree root.
 * Assert:  permitted, denied, denied.
 */
test("evaluate judges a git command in a worktree by the settings' worktree root", () => {
  // Arrange
  const raw = bash("git -C wt/unit add -- src/lib.rs");
  // Act
  const results = [
    evaluate(raw, ALLOWLIST_TEXT, SETTINGS_TEXT),
    evaluate(raw, ALLOWLIST_TEXT, null),
    evaluate(raw, ALLOWLIST_TEXT, "{\"loopBound\":3}"),
  ];
  // Assert
  assert.deepEqual(results, [PERMITTED, DENIED, DENIED]);
}); // evaluate judges a git command in a worktree by the settings' worktree root
