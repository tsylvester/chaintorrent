// Unit tests for the Claude Code compaction hooks. Branch contract: ./handoff-recovery.interaction.spec.md
// Run: node --test .claude/hooks/handoff-recovery.test.mts  (Node 22.18+)

import { test } from "node:test";
import assert from "node:assert/strict";
import { outputFor, RECOVERY_CONTEXT, SUMMARY_INSTRUCTIONS } from "./handoff-recovery.mts";

/**
 * Contract: PreCompact returns the summary instructions as plain stdout, for a manual or an automatic compaction.
 * Arrange: PreCompact inputs with trigger manual and auto.
 * Act:     outputFor on each.
 * Assert:  the summary instructions, twice.
 */
test("outputFor returns the summary instructions for PreCompact", () => {
  // Arrange
  const inputs = [
    JSON.stringify({ hook_event_name: "PreCompact", trigger: "manual" }),
    JSON.stringify({ hook_event_name: "PreCompact", trigger: "auto" }),
  ];
  // Act
  const results = inputs.map(outputFor);
  // Assert
  assert.deepEqual(results, [SUMMARY_INSTRUCTIONS, SUMMARY_INSTRUCTIONS]);
}); // outputFor returns the summary instructions for PreCompact

/**
 * Contract: SessionStart after a compaction returns the recovery context as SessionStart additionalContext JSON.
 * Arrange: a SessionStart input with source compact.
 * Act:     outputFor.
 * Assert:  the JSON body naming SessionStart and the recovery context.
 */
test("outputFor returns the recovery context for SessionStart after compaction", () => {
  // Arrange
  const input = JSON.stringify({ hook_event_name: "SessionStart", source: "compact" });
  // Act
  const result = outputFor(input);
  // Assert
  assert.deepEqual(JSON.parse(result ?? "null"), {
    hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: RECOVERY_CONTEXT },
  });
}); // outputFor returns the recovery context for SessionStart after compaction

/**
 * Contract: any other input yields no output.
 * Arrange: SessionStart with sources startup, resume, clear, and fork; another event; a non-object; malformed JSON.
 * Act:     outputFor on each.
 * Assert:  null for each.
 */
test("outputFor returns nothing for any other input", () => {
  // Arrange
  const inputs = [
    JSON.stringify({ hook_event_name: "SessionStart", source: "startup" }),
    JSON.stringify({ hook_event_name: "SessionStart", source: "resume" }),
    JSON.stringify({ hook_event_name: "SessionStart", source: "clear" }),
    JSON.stringify({ hook_event_name: "SessionStart", source: "fork" }),
    JSON.stringify({ hook_event_name: "PostCompact" }),
    JSON.stringify(["PreCompact"]),
    "{not json",
  ];
  // Act
  const results = inputs.map(outputFor);
  // Assert
  assert.deepEqual(results, [null, null, null, null, null, null, null]);
}); // outputFor returns nothing for any other input
