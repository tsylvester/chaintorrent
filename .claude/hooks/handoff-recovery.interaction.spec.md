# Claude Code compaction hooks — interaction spec

The branch contract of [`handoff-recovery.mts`](./handoff-recovery.mts), registered in `.claude/settings.json` for `PreCompact` and for `SessionStart` with matcher `compact`. It points an orchestrator session back to its live handoff across a compaction, as [handoff](../../docs/agents/process/orchestration/handoff.md) states. `outputFor` is exported and pure: the raw hook input is handed in.

## `outputFor(raw)`

The record is parsed (dependency call: `parseRecord`).

- **`raw` is not a JSON object.** Outcome: `null`: no output.
- **`hook_event_name` is `PreCompact`.** Outcome: `SUMMARY_INSTRUCTIONS`, as plain text: Claude Code makes a `PreCompact` hook's stdout instructions for the compaction summary.
- **`hook_event_name` is `SessionStart` and `source` is `compact`.** Outcome: a `SessionStart` response whose `additionalContext` is `RECOVERY_CONTEXT`.
- **Otherwise.** Outcome: `null`.

## `main()`

Reads standard input (dependency call: `readStdin`), writes `outputFor`'s outcome to standard output where it is not `null`, and exits 0. It never blocks compaction or the session.
