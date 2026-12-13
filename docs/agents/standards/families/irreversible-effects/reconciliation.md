# Retry, reconciliation, and completion

Part of [Irreversible side effects and saga orchestration](../irreversible-effects.md).

- **Retry, reconciliation, and completion.** After a lease lapses, a retry or background completer reconciles by querying the outside service under the recorded identity. If the service has no record and deduplicates on that identity, the stage re-runs the effect under the same identity. If the service cannot query or deduplicate by identity, the member declares that its effect may repeat after a crash; the plan must explicitly admit repetition for that stage as a plan parameter or the fold refuses the plan. Each irreversible family exposes a reconciliation entrypoint over its store and service ports; a completer reconciles lapsed records without waiting for retries and raises unresolvable records through a driven operator-escalation adapter port.
