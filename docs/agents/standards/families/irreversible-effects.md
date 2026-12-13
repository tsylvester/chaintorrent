# Irreversible side effects and saga orchestration

Every stage, inner call, or compensation performing an irreversible side effect is idempotent under a run-supplied key carrying its issue time:

## Members

- [Durable store and at-rest encryption](irreversible-effects/durable-store.md)
- [Before the effect](irreversible-effects/before-the-effect.md)
- [Outcome records](irreversible-effects/outcome-records.md)
- [In-flight leases](irreversible-effects/leases.md)
- [Retry, reconciliation, and completion](irreversible-effects/reconciliation.md)
- [Finality modes and later refusals](irreversible-effects/finality.md)
- [Orchestration and sagas](irreversible-effects/sagas.md)
