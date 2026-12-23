//! Shared workspace test-support telemetry capture owning the single global `std::sync::OnceLock` `tracing::Subscriber` installed via `tracing::subscriber::set_global_default`, the drop- and panic-safe thread-local arming guard invoking `tracing::callsite::rebuild_interest_cache()` at every arm, caller target filtering, bounded record overflow failure, consumer-agnostic recorded span and event data types, and deterministic unarmed-first-callsite regression proof.
//!
//! Dependencies: none (zero upstream workspace folders).
//!
//! Ownership and boundary:
//! - Single workspace test-support owner exported strictly behind `feature = "test-support"`, built directly on lockfile-pinned `tracing` (`0.1`, minimal `std` feature) with zero workspace package dependencies and zero production consumers.
//! - Consuming packages declare `telemetry-capture` solely in `[dev-dependencies]` (or as an optional dependency enabled only by the consumer's own `test-support` feature) and never implement a local test `tracing::Subscriber`, call `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache` in tests, or wrap this capture in a local harness.
//! - Consumer-agnostic data surface: returns recorded spans (span identity, name, `tracing::Level`, recorded fields, optional parent span identity, and enter and exit counts) and recorded events (target, `tracing::Level`, recorded fields, and optional parent span identity) as plain data. Expected span names, field names, and secret-redaction checks remain strictly inside each consuming test.
//!
//! Rationale:
//! - Direct `tracing::Subscriber` over lockfile-pinned `tracing` without an additional capture crate: no third-party Rust crate satisfies all required invariants (`tracing-test` buffers formatted text without structured span parent links or enter/exit counts and lacks `Interest::sometimes()`, `max_level_hint -> None`, `rebuild_interest_cache()`, and overflow failure; `tracing-mock` uses scoped `with_default` subject to the callsite-interest race; `tracing-capture` is a `tracing-subscriber` `Layer` without global `OnceLock` installation, drop/panic-safe thread-local disarming, `rebuild_interest_cache()`, or bounded overflow failure).
//! - Global `OnceLock` subscriber returning `Interest::sometimes()` and `max_level_hint -> None` paired with `tracing::callsite::rebuild_interest_cache()` on every arm: `tracing` caches callsite interest process-wide against the default subscriber of whichever thread reaches a callsite initially while only one subscriber exists; a scoped `with_default` or `set_default` subscriber allows an unarmed parallel thread to cache `Interest::never()`, causing scheduling-dependent missed spans and events under multi-threaded test runners. Panicking with the `set_global_default` `Err` message prevents silent execution with an uninstalled capture, and rebuilding the interest cache at every arm clears any `Interest::never()` cached while installation was racing with another thread.
//! - Per-thread thread-local store slot with RAII `Drop` disarming and a caller-bounded record limit: keeps parallel armed tests isolated without cross-thread serialization locks, guarantees cleanup across panic unwinds for subsequent tests reusing the thread, ensures unarmed tests retain zero records, and fails runaway instrumentation instead of exhausting memory.
//!
//! Requirements:
//! - `RO-04`
//! - `RO-05`
//! - `XA-07`
//!
//! Branches (`arm`, global `tracing::Subscriber`, and guard `Drop`):
//! - `BRANCH-TELEMETRY-CAPTURE-INSTALL-ONCE`:
//!   Condition: an arm call runs when the process-wide `std::sync::OnceLock` global subscriber slot is uninitialized or already initialized, or `tracing` queries `register_callsite`, `max_level_hint`, or `enabled` on the installed subscriber.
//!   Decision: initialize the sole global `tracing::Subscriber` once behind `std::sync::OnceLock` via `tracing::subscriber::set_global_default` without discarding `Err` and without falling back to `set_default` or `with_default`; return `tracing::subscriber::Interest::sometimes()` from `register_callsite`, `None` from `max_level_hint`, and whether the calling thread's thread-local capture slot is currently armed from `enabled`.
//!   Dependency called: `std::sync::OnceLock::get_or_init` and `tracing::subscriber::set_global_default` (zero workspace package dependencies).
//!   Outcome: installs the single global subscriber once and reuses it across subsequent arms, panicking with the `set_global_default` `Err` message if installation fails, and never marks any callsite permanently uninterested.
//! - `BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD`:
//!   Condition: a test arms capture on the calling thread with a caller-specified target filter and bounded maximum record limit, and emits `tracing` spans and events on that thread (directly or on a current-thread executor).
//!   Decision: ensure global subscriber installation, install a fresh target-filtered, bounded record store into the calling thread's thread-local slot, and call `tracing::callsite::rebuild_interest_cache()` before returning the guard; while armed, filter span and event callbacks against the caller's target set and enforce the caller's maximum record limit and span enter/exit counters with checked arithmetic before recording.
//!   Dependency called: `tracing::callsite::rebuild_interest_cache` (zero workspace package dependencies).
//!   Outcome: returns the scoped arming guard yielding consumer-agnostic recorded spans (span identity, name, `tracing::Level`, recorded fields, optional parent span identity, and enter and exit counts) and recorded events (target, `tracing::Level`, recorded fields, and optional parent span identity) for matching targets, ignores non-matching targets, and panics to fail the test immediately whenever an additional record would exceed the configured limit or a span enter/exit counter would overflow (never silently dropping records or fields).
//! - `BRANCH-TELEMETRY-CAPTURE-DISARM-ON-DROP-AND-PANIC`:
//!   Condition: the arming guard drops on normal scope exit or during panic unwinding, an unarmed thread executes instrumented code, or multiple parallel threads arm capture concurrently.
//!   Decision: `Drop::drop` removes and empties the calling thread's thread-local capture slot unconditionally (including on panic unwind); `enabled` and recording callbacks inspect only the calling thread's thread-local slot without cross-thread serialization locks.
//!   Dependency called: none (thread-local slot state alone; zero workspace package dependencies).
//!   Outcome: disarms the calling thread and empties its store on both normal drop and panic unwind so subsequent tests reusing the thread observe an unarmed empty slot, unarmed threads record nothing and retain zero records, and concurrently armed threads maintain isolated per-thread stores with zero cross-thread leakage.
//! - `BRANCH-TELEMETRY-CAPTURE-UNARMED-FIRST-CALLSITE`:
//!   Condition: an unarmed thread reaches a `tracing` callsite prior to arming and joins to completion before an arming thread arms capture and emits an event from that same callsite.
//!   Decision: the global subscriber's `register_callsite -> Interest::sometimes()` and `max_level_hint -> None` paired with `tracing::callsite::rebuild_interest_cache()` at every arm re-evaluate callsite interest against the armed thread's active store in fixed deterministic order with zero retries, warm-up calls, yields, sleeps, or locks.
//!   Dependency called: `tracing::callsite::rebuild_interest_cache` (zero workspace package dependencies).
//!   Outcome: captures the event emitted on the armed thread from that previously unarmed callsite deterministically under both parallel multi-threaded and process-isolated test runners.
