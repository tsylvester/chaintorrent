# Telemetry capture

Part of [Tests](../tests.md).

A Rust test that asserts [required instrumentation](../../code/instrumentation/required-instrumentation.md) captures the spans and events the code under test emits. `tracing` keeps state that every test in a process shares, so a capture built the obvious way passes alone and fails at random when tests run on parallel threads. The workspace therefore holds one capture, in one package, and every test uses it.

## One owner

- **The telemetry-capture package.** One [test-support package](../../structure/boundaries/placement.md) owns the recording subscriber, its installation, the arming guard, the recorded span and event types, and the tests that prove them. No other package implements `tracing::Subscriber` for a test, calls `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache` in a test, or wraps the capture in a harness of its own.
- **The capture knows no consumer.** It returns what it recorded as data: each span's name, level, fields, parent, and enter and exit counts, and each event's level, fields, and parent span. The span names, fields, and secrets a test expects stay in that test.
- **Missing means halt.** Where the package does not exist or lacks something a test needs, the run reports a discovery and halts ([locate before create](../../structure/tdd-ordering/locate-before-create.md)). It never writes a local capture. Planning the package first looks for a third-party package that provides the capability ([third-party capabilities](../../families/third-party-capabilities.md)).

## Why a scoped subscriber fails

`tracing` caches each callsite's interest for the whole process. While only one subscriber is registered, a callsite reached for the first time asks the default subscriber of the thread that reached it, not the registered one. So when one test has set a subscriber with `with_default` or `set_default`, and a thread without one reaches a callsite first, the callsite is cached as `Interest::never()` and the first test misses that span or event. Which thread arrives first depends on scheduling.

A runner that gives each test its own process hides this defect, and a runner that runs tests as threads of one process exposes it. A pass under the first is no evidence that a capture is sound.

## What the capture does

The capture is a [test-only observation hook](shared-standards.md) and obeys that rule: armed, scoped per thread, and bounded.

- **Installed once.** The first arm installs one global subscriber with `set_global_default`, behind a `OnceLock`. An `Err` panics with its message, because discarding it leaves the capture uninstalled without saying so.
- **Never uninterested.** The subscriber's `register_callsite` returns `Interest::sometimes()`, its `max_level_hint` returns `None`, and its `enabled` returns whether the calling thread is armed.
- **Armed by a guard.** Arming puts a store in a thread-local slot and returns a guard. Dropping the guard empties the slot, on the panic path too. The caller states which targets the store records and the most records it may hold, and a record past that limit fails the test.
- **Rebuilt at every arm.** After installation and before the code under test runs, arming calls `tracing::callsite::rebuild_interest_cache()`, which corrects a callsite another thread cached as never while the subscriber was being installed.
- **Proven against the defect.** One of its tests has an unarmed thread reach a callsite and joins that thread, then arms and asserts that the same callsite's event is captured. The order is fixed, so the test proves the case under every runner.

## Using it

- A test arms the capture, drives the code under test on the arming thread, directly or on a current-thread executor, and asserts on the returned records.
- A retry, a warm-up call, a yield, a sleep, or a lock around capture tests is a defect ([test cost](test-cost.md)).

## Diagnosing the failure

A span, event, or field that is missing in one run and present in the next, or missing only when tests run in parallel, is first checked against this file: look for a capture outside the telemetry-capture package. The remedy moves the test onto the shared capture and deletes the local one. Rerunning, retrying, or serializing the tests is not a remedy ([debugging](../../../process/proof/debugging.md)).
