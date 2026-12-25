# Bounded process-boundary calls

Part of [Families](../families.md).

- **Deadlines.** Every call an adapter makes across a process boundary that can make its caller wait runs under a deadline from the adapter's declared settings. A deadline that elapses before an irreversible effect enters in-flight custody is a `PreEffectFailure`; one that elapses while the effect is in flight is an `AmbiguousInFlightFailure`, settled by reconciliation.
- **Cancel safety.** An adapter call is cancel-safe: cancelling it before an irreversible effect enters in-flight custody leaves no effect and no custody, and cancelling it afterwards leaves the in-flight record to lapse to reconciliation. An inner call is cancelled with the call that made it.
- **Retries.** A call with no irreversible effect is retried only as the adapter's declared retry settings state: bounded in attempts, spaced by backoff with jitter, and only on a failure its declaration names as transient. An irreversible call retries only as [Irreversible side effects and saga orchestration](irreversible-effects.md) states.
- **Bounded intake.** Every queue, buffer, and collection fed from outside the process has a declared bound and refuses work past it. A driving adapter refuses an inbound message past its declared size bound before parsing it, as a value refusal; plan intake refuses a configuration document past its declared size bound before parsing it, as a configuration refusal.
- **Configured, then measured.** Each deadline, retry setting, and bound is a declared setting with a shipped default. An adapter's are admitted by its settings admission and adjusted from what [instrumentation](../code/instrumentation/required-instrumentation.md) measures.
