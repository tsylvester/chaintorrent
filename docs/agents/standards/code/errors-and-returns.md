# Errors and Returns

Every fallible operation returns a typed two-arm outcome, and every error is surfaced intact with full type fidelity. This topic owns error **representation**, **handling**, **equality**, **opaque-source recovery**, and **single-use input recovery** across Rust and TypeScript; [composition](composition.md) owns signature shapes.

Cited by: planning view (folder module-documentation branch contracts) and implementation view (interface, unit test, contract test, and implementation steps). Governed by all Process topics.

## Members

- [Errors are typed](errors-and-returns/typed-errors.md)
- [Ownership, thread safety, and secret safety](errors-and-returns/ownership-and-thread-safety.md)
- [Errors are surfaced, never altered](errors-and-returns/surfaced-never-altered.md)
- [A family's errors](errors-and-returns/family-errors.md)
- [Orchestrator error, single-use recovery, and pre-run refusals](errors-and-returns/orchestrator-error-and-recovery.md)
- [Outcome records are data, never errors](errors-and-returns/outcome-records.md)
- [Error equality and opaque-source recovery](errors-and-returns/equality-and-recovery.md)
- [The return is always a two-arm union](errors-and-returns/two-arm-returns.md)

## Precedence

This topic outranks the statement of work. Any contract or implementation that adds concrete variants to a family error, wraps family/port/acceptance/orchestrator returns in per-function return structs, shares errors via `Arc`/`Rc`, emits non-`Send + Sync + 'static` errors, stores errors or error codes in outcome records, drops opaque-source downcasting or single-use pre-effect recovery, hoists a flavor into a three-arm top-level union, or swallows/rewrites an error is defective — comply with this topic and report the discrepancy.
