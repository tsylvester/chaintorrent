// Unit tests for the Claude Code terminal guard adapter. Branch contract: ./interaction.spec.md
// Run: node --test .claude/terminal-guard/guard.test.mts  (Node 22.18+)

import { test } from "node:test";
import assert from "node:assert/strict";
import { DENIAL } from "../../.agent/terminal-guard/engine.mts";
import { commandOf, evaluate, outcomeOf } from "./guard.mts";

const ALLOWLIST_TEXT = JSON.stringify({
  allow: ["cargo check"],
  roles: { orchestrate: ["cargo test"] },
});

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
  const results = raws.map((raw) => evaluate(raw, ALLOWLIST_TEXT));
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
  const results = [evaluate(raw, null), evaluate(raw, "{\"allow\":\"cargo check\"}")];
  // Assert
  assert.deepEqual(results, [DENIED, DENIED]);
}); // evaluate denies every command when the allowlist cannot be read

/**
 * Contract: the role is the input's agent_type: the orchestrate role is admitted its entries; no role and other roles are not.
 * Arrange: "cargo test" as agent_type " orchestrate ", as implement, and with no agent_type; "cargo check" with no agent_type.
 * Act:     evaluate each.
 * Assert:  permitted, denied, denied, permitted.
 */
test("evaluate admits the role entries to the agent_type that names the role", () => {
  // Arrange
  const raws = [
    bash("cargo test", " orchestrate "),
    bash("cargo test", "implement"),
    bash("cargo test"),
    bash("cargo check"),
  ];
  // Act
  const results = raws.map((raw) => evaluate(raw, ALLOWLIST_TEXT));
  // Assert
  assert.deepEqual(results, [PERMITTED, DENIED, DENIED, PERMITTED]);
}); // evaluate admits the role entries to the agent_type that names the role
