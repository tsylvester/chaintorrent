# `loopBound` exhausted on `filesystem-port/call` telemetry event count assertion (`test_telemetry.rs:342`)

- **Kind:** `loopBound` exhausted
- **Source:** `chk-r4-filesystem-port-call` (`run-checks` r4 on `packages/filesystem-port/src/call` in `.agent/worktrees/impl-filesystem-port-call-v2`, following `2` test runs in `implement` and `1` `test-failure` run `tf-r1-filesystem-port-call` = `3/3` `loopBound`):

  > ```text
  > failures:
  >
  > ---- call::test_telemetry::call_filesystem_emits_duration_canonical_refusal_identifiers_and_governed_settings stdout ----
  >
  > thread 'call::test_telemetry::call_filesystem_emits_duration_canonical_refusal_identifiers_and_governed_settings' (1657948) panicked at packages\filesystem-port\src\call\test_telemetry.rs:342:5:
  > assertion `left == right` failed
  >   left: 2
  >  right: 3
  >
  > failures:
  >     call::test_telemetry::call_filesystem_emits_duration_canonical_refusal_identifiers_and_governed_settings
  >
  > test result: FAILED. 134 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.58s
  > ```

- **Blocks:** `packages/filesystem-port/src/call` (`filesystem-port/call`) and `packages/filesystem-port/src/port_substitute` (`filesystem-port/port_substitute` implementation; `generate` is unblocked)
- **Status:** `released`
- **Resolution:** owner reset `loopBound` for one additional `test-failure` pass in `.agent/worktrees/impl-filesystem-port-call-v2` with the process-global thread-routing `RecordingSubscriber` diagnosis below; resolves when `node: filesystem-port/call` lands.

Yes. The source is correct. The test's capture harness is unsound when it runs in parallel with the other tests, so it misses one of the three WARN outcome events. This is a **test defect**, confined to [test_telemetry.rs](.agent/worktrees/impl-filesystem-port-call-v2/packages/filesystem-port/src/call/test_telemetry.rs). I couldn't run the tests because the terminal guard blocks them, so this comes from reading the output, the source, and the `tracing-core` 0.1.37 code.

## Root cause

**The source emits three outcome events, as the docs require.** All three refusal paths go through `emit_refusal_warning` ([dispatch.rs:62](.agent/worktrees/impl-filesystem-port-call-v2/packages/filesystem-port/src/call/dispatch.rs:62)). Every branch of that function emits `warn!` with `disposition` and `duration_micros`. Each refusal kind hits a different `warn!` call site:
- `UnselectedIdentifier` → line 92
- `ReceiptFormRefusal` → line 76
- the member-source refusal for the oversized payload → line 132

The test's earlier assertions already prove all four calls ran their expected paths: 4 spans, 1 INFO event, 1 `governed_setting` event, and the right error details. So the only explanation for `2` instead of `3` is that one of those three `warn!` sites was switched off. In `tracing`, that means its cached "interest" was set to `never`.

**Why it gets switched off:**
1. `tracing-core` starts its global maximum level at `OFF`. Until the first subscriber is created, every `warn!` in the other tests returns early, so none of the event sites register.
2. The test's `Dispatch::new` raises the global maximum level to `TRACE`. From then on, every test thread registers an event site the first time it reaches it.
3. Only one dispatcher is ever registered in the process, so `tracing-core`'s "just one dispatcher" shortcut stays on (`has_just_one = dispatchers.len() <= 1`). In that mode, a site's interest is decided by the default subscriber of whichever thread reaches it first.
4. Other `call::` tests run on other threads with no subscriber. If one of them reaches a refusal site first, during this test's window, that site is cached as `never` for the whole process. This test's own event at that site is then dropped. The `rebuild_interest_cache()` call at the start of the closure doesn't help, because the site registers after it.

The member-source site (line 132) is the likeliest one to be lost. It is the most common fallback across the suite, and this test reaches it last. The fix doesn't depend on which site it is.

This is also why the earlier fix attempts kept failing: nothing in the source or the assertions was wrong. Sibling packages already solved this. `clock-port` and `proof-port` install one process-global, thread-routed recording subscriber, so every site gets `Interest::always()` no matter which thread reaches it first. `kem-port`, `envelope-port` and `hashing-port` use a pinned extra dispatcher plus warm-up calls instead.

## Disposition (test defect, blocking)

All edits are in `packages/filesystem-port/src/call/test_telemetry.rs`. Nothing goes outside the folder and no module-documentation edit is needed. The fix follows the `clock-port` harness.

**1. Module doc**, replace
`//! Unit tests proving [`super::call_filesystem`] `tracing` span, monotonic`
with
`//! Process-global thread-routing `RecordingSubscriber` harness (`tracing::dispatcher::set_global_default`) and unit tests proving [`super::call_filesystem`] `tracing` span, monotonic`

**2. Imports**, replace
```rust
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
```
with
```rust
use std::cell::RefCell;
use std::sync::OnceLock;

use tracing::dispatcher::Dispatch;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
```

**3. Harness.** Replace everything from `#[derive(Default)]\nstruct TelemetryStore {` through the end of `impl Subscriber for RecordingSubscriber` (lines 75–134) with:
```rust
const NON_RECORDING_SPAN_ID: u64 = u64::MAX;

static GLOBAL_RECORDING_SUBSCRIBER: OnceLock<()> = OnceLock::new();

#[derive(Clone, Debug, Default)]
struct TelemetryStore {
    next_span_id: u64,
    spans: Vec<RecordedSpan>,
    events: Vec<RecordedEvent>,
}

thread_local! {
    static ACTIVE_THREAD_TELEMETRY: RefCell<Option<TelemetryStore>> = const { RefCell::new(None) };
}

struct ThreadTelemetryCaptureGuard;

impl ThreadTelemetryCaptureGuard {
    fn activate() -> Self {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut guard = slot.borrow_mut();
            assert!(guard.is_none(), "nested telemetry capture on the same thread is unsupported");
            *guard = Some(TelemetryStore { next_span_id: 1_u64, ..Default::default() });
        });
        Self
    }

    fn take(self) -> TelemetryStore {
        ACTIVE_THREAD_TELEMETRY
            .with(|slot| slot.borrow_mut().take())
            .expect("telemetry capture is active on the current test thread")
    }
}

impl Drop for ThreadTelemetryCaptureGuard {
    fn drop(&mut self) {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

struct RecordingSubscriber;

impl Subscriber for RecordingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(store) = borrow.as_mut() else {
                return Id::from_u64(NON_RECORDING_SPAN_ID);
            };
            let mut visitor = TelemetryVisitor::default();
            span.record(&mut visitor);
            store.spans.push(RecordedSpan {
                name: span.metadata().name().to_owned(),
                fields: visitor,
            });
            let id = store.next_span_id;
            store.next_span_id = store.next_span_id.saturating_add(1_u64);
            Id::from_u64(id)
        })
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            if let Some(store) = slot.borrow_mut().as_mut() {
                let mut visitor = TelemetryVisitor::default();
                event.record(&mut visitor);
                store.events.push(RecordedEvent {
                    level: *event.metadata().level(),
                    fields: visitor,
                });
            }
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn install_global_recording_subscriber() {
    GLOBAL_RECORDING_SUBSCRIBER.get_or_init(|| {
        tracing::dispatcher::set_global_default(Dispatch::new(RecordingSubscriber)).expect(
            "filesystem-port test process installs a single global RecordingSubscriber dispatcher",
        );
    });
}

fn with_recording_subscriber<T>(f: impl FnOnce() -> T) -> (T, TelemetryStore) {
    install_global_recording_subscriber();
    let capture = ThreadTelemetryCaptureGuard::activate();
    let output = f();
    (output, capture.take())
}
```

**4. Arrange/Act/Assert comments**, three replacements:
- Replace `Arrange: a local RecordingSubscriber capturing spans and events across` with `Arrange: the process-global thread-routing RecordingSubscriber capturing this thread's spans and events across`.
- Replace `Act: poll all four call_filesystem invocations under tracing::subscriber::with_default.` with `Act: poll all four call_filesystem invocations inside with_recording_subscriber.`
- Replace `subscriber capturing spans and events across` only if it still appears after the first replacement (it shouldn't).

**5. Arrange setup**, replace
```rust
    let store = Arc::new(Mutex::new(TelemetryStore::default()));
    let subscriber = RecordingSubscriber::new(Arc::clone(&store));
    let capped_write
```
with
```rust
    let capped_write
```

**6. Act**, replace
```rust
    let (ok_res, unsel_res, slot_res, bound_res) =
        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            (
```
with
```rust
    let ((ok_res, unsel_res, slot_res, bound_res), telemetry) =
        with_recording_subscriber(|| {
            (
```
Keep the four `poll_ready(...)` lines and the closing `)` and `});` as they are.

**7. Assert**, replace
`let guard = store.lock().expect("telemetry store lock not poisoned");`
with
`let guard = &telemetry;`

All the existing assertions, including `outcome_warns.len() == 3` and the order of the outcome events, stay as they are. Every thread now routes through the same subscriber, but only this thread records, so the counts are exact and no longer depend on scheduling.

There are no pending tests and no errors in other folders.

## Next step

Reset `loopBound` for one more `test-failure` pass in `.agent/worktrees/impl-filesystem-port-call-v2`, with this diagnosis as its input. After the format, typecheck, lint and doc checks it should pass. Once it does, the owner-queue item can be closed and `filesystem-port/port_substitute` is no longer blocked. Want me to apply the edit here instead?
