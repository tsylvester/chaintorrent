// Claude Code compaction hooks for orchestrator sessions: `PreCompact` and `SessionStart` with matcher `compact`.
// Points an orchestrator back to its live handoff across a compaction: docs/agents/process/orchestration/handoff.md.
// Branch contract: ./handoff-recovery.interaction.spec.md. Runs under Node 22.18+ (native type stripping).

import process from "node:process";
import { isEntry, parseRecord, readStdin } from "../../.agent/scope-guard/engine.mts";

export interface SessionStartResponse {
  hookSpecificOutput: {
    hookEventName: "SessionStart";
    additionalContext: string;
  };
}

export const SUMMARY_INSTRUCTIONS =
  "If this session is an orchestrator session (orchestrate or orchestrate-planning), the summary must carry, " +
  "verbatim, the path of the live handoff under .agent/handoffs/, which holds the session's state " +
  "(docs/agents/process/orchestration/handoff.md).";

export const RECOVERY_CONTEXT =
  "This session was just compacted. If it is an orchestrator session (orchestrate or orchestrate-planning), " +
  "re-read its live handoff under .agent/handoffs/ before any dispatch: it is current to the last dispatch, " +
  "return, or commit, and the runs it names in flight are still running in this session. Continue from it, " +
  "checking each path's line against disk before acting on that path, as " +
  "docs/agents/process/orchestration/handoff.md states; do not rebuild the state. Otherwise ignore this note.";

// The hook's stdout for one hook input: the summary instructions for PreCompact, the recovery context for a
// SessionStart after compaction, and nothing for any other input.
export function outputFor(raw: string): string | null {
  const record = parseRecord(raw);
  if (record === null) return null;
  const event = record.hook_event_name;
  if (event === "PreCompact") return SUMMARY_INSTRUCTIONS;
  if (event === "SessionStart" && record.source === "compact") {
    const body: SessionStartResponse = {
      hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: RECOVERY_CONTEXT },
    };
    return JSON.stringify(body);
  }
  return null;
}

async function main(): Promise<void> {
  const output = outputFor(await readStdin());
  if (output !== null) process.stdout.write(output);
  process.exitCode = 0;
}

if (isEntry(import.meta)) main();
