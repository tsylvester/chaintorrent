# Orchestration and sagas

Part of [Irreversible side effects and saga orchestration](../irreversible-effects.md).

- **Orchestration and sagas.** The orchestrator invokes families in DAG dependency order without nesting composition. Where a plan contains compensable stages, the orchestrator persists run-level saga progress under the run's key, runs wired compensations in reverse topological order over provisionally committed stages if a later stage refuses, and runs wired finalizers once all refusal-capable stages succeed; the completer reconciles lapsed provisional saga runs and escalates unresolvable compensation failures.
