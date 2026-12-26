//! Controllable advancing stateful `IClockPort` substitute and port-contract test runner behind `test-support` over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`crate::call`], and [`boundary_wrappers::idempotency_primitives`].
//!
//! This `test-support` family port-substitute and port-verification folder (`#[cfg(any(test, feature = "test-support"))]`) depends exclusively on [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`crate::call`], and [`boundary_wrappers::idempotency_primitives`] (plus `proptest`-backed generators exposed through [`crate::declaration`]) with zero operating-system clock or timer syscalls, zero async-runtime sleep handles, zero concrete, adapter, or vendor dependencies, zero telemetry reporting, zero `tracing` or `telemetry-capture` dependencies (adapters alone report telemetry), zero test-double variants added to `ClockIdentifier`, zero numeric `as` conversions, and zero `Arc` or `Rc` on any error type:
//! - Named initial-clock, auto-advancement, and fault-queue constants:
//!   - `DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS` (`1_700_000_000_000_u64`, inside `MIN_WALL_CLOCK_UNIX_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS` from [`crate::declaration`]) and `DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS` (`10_000_u64`, inside `0..=MAX_REPRESENTABLE_CLOCK_MILLIS`).
//!     Rationale: starting wall-clock time well above `MIN_WALL_CLOCK_UNIX_MILLIS` (`1_u64`) and monotonic ticks above `0_u64` gives `XA-06` freshness checks and backward wall-clock regression transitions immediate non-underflowing headroom for both fresh and stale anchors without preliminary advancement calls.
//!   - `DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS` (`0_u64`) and `MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS` (`64_usize`).
//!     Rationale: a `0_u64` default per-sample automatic step keeps repeated `WallClockSample`, `MonotonicSample`, and `FreshnessWindowCheck` reads stationary until a test explicitly calls `advance_clock`, `regress_wall_clock`, or `RetryBackoffWait` (while admitting positive `auto_step_millis` for deterministic per-read tick schedules), and capping FIFO one-shot fault queues at `64` bounds in-memory test state across multi-attempt `XA-10` retry sequences.
//! - Closed concrete-independent substitute fault, service-state, and fault-probe mode identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), all omitting `std::fmt::Display` so structured diagnostics render exclusively through exhaustive `name(self) -> &'static str` while `Debug` remains diagnostics-only:
//!   - `ClockSubstituteFault` (declaring distinct variant identifiers sharing zero leading prefix word and zero trailing suffix word) enumerating:
//!     - `SourceUnavailable` (`"source_unavailable"`) — simulated operating-system hardware clock, pre-epoch, or out-of-range clock fault (valid on direct reads and waits);
//!     - `DeadlineElapsed` (`"deadline_elapsed"`) — simulated adapter operational deadline expiry prior to `IClockPort::wait_retry` completion (never expected on direct `IClockPort::read`);
//!     - `ReadingCorrupted` (`"reading_corrupted"`) — simulated out-of-bounds or post-wait monotonic-regressed raw reading rejected by post-sample [`crate::declaration`] timestamp product encoding;
//!     - Exposes `ClockSubstituteFault::name(self) -> &'static str` and `ClockSubstituteFault::disposition(self) -> ClockDisposition` mapping `SourceUnavailable` and `DeadlineElapsed` to `ClockDisposition::PreEffectFailure` and `ReadingCorrupted` to `ClockDisposition::ValueRefusal` (never `SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
//!     - Rationale: models every outer-edge process-boundary failure and post-sample reading rejection in [`crate::port`] that no valid request payload alone triggers on a healthy host OS, keeping `ClockDisposition` classification single-sourced on the fault identifier.
//!   - `ClockSubstituteServiceState` enumerating `Operational` (`"operational"`) and `FaultLatch(ClockSubstituteFault)` (delegating `ClockSubstituteServiceState::name(self) -> &'static str` to `fault.name()`, yielding four distinct canonical spellings across the four state values).
//!     Rationale: constructs `ClockPortSubstitute` in an explicit initial service state — either normal `Operational` timekeeping or a latched outer-edge fault state — without duplicating `ClockSubstituteFault` variants across two enums.
//!   - `ClockFaultProbeMode` enumerating `Mandatory` (`"mandatory"`) and `OmittedForLiveService` (`"omitted_for_live_service"`), exposing `ClockFaultProbeMode::name(self) -> &'static str`.
//!     Rationale: requires outer-edge `PreEffectFailure` port verification by default in family substitute tests and deterministic adapter fixture checks while allowing out-of-band live OS verification runs (where healthy host hardware clocks cannot be faulted on demand) to opt out explicitly rather than silently skipping `None` handles.
//! - Thread-safe uniquely owned substitute member error `ClockSubstituteError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, omitting `Hash` because `ClockDeclarationError` from [`crate::declaration`] does not implement `Hash`, and prohibiting `Arc` or `Rc`):
//!   - Closed variants (sharing zero leading prefix word and zero trailing suffix word):
//!     - `ZeroInitialWallClock` — `initial_wall_unix_millis < MIN_WALL_CLOCK_UNIX_MILLIS` (`0_u64`);
//!     - `TimestampOutOfBounds { actual_millis: u64, max_millis: u64 }` — `initial_wall_unix_millis`, `initial_monotonic_millis`, or `auto_step_millis` exceeds `MAX_REPRESENTABLE_CLOCK_MILLIS`;
//!     - `FaultQueueOverflow { actual_count: usize, max_count: usize }` — initial `queued_faults` length or `enqueue_fault` exceeds `MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS` (`64`);
//!     - `ClockStepOverflow { base_millis: u64, delta_millis: u64, max_millis: u64 }` — checked addition during `advance_clock`, `auto_step_millis`, or `RetryBackoffWait` overflows `u64` or exceeds `MAX_REPRESENTABLE_CLOCK_MILLIS`;
//!     - `ZeroWallRegressionDelta` — `regress_wall_clock` received `backward_delta_millis == 0_u64`;
//!     - `WallRegressionBelowFloor { current_wall_unix_millis: u64, backward_delta_millis: u64, min_wall_unix_millis: u64 }` — `regress_wall_clock` checked subtraction underflows `u64` or drops below `MIN_WALL_CLOCK_UNIX_MILLIS`;
//!     - `MalformedRequestReceipt { source: ClockDeclarationError }` — `ClockRequestProduct::decode_receipt` rejected a corrupt or out-of-bounds canonical request frame;
//!     - `TimestampEncodingRejected { source: ClockDeclarationError }` — post-sample `FreshnessWindowBounds::evaluate_freshness` or `ClockTimestampProduct::encode` rejected an out-of-bounds or completion-regressed reading (exercised deterministically under `ClockSubstituteFault::ReadingCorrupted`);
//!     - `InjectedFaultTriggered { fault: ClockSubstituteFault, operation: ClockOperationKind }` — active latched or FIFO-dequeued `SourceUnavailable` or `DeadlineElapsed` fault rejected the decoded `operation`.
//!   - Implements secret-free diagnostics-only `std::fmt::Display` rendering closed identifiers via `ClockSubstituteFault::name`, `ClockDisposition::name`, and `ClockOperationKind::name` and `std::error::Error::source` exposing `Some(source)` on `MalformedRequestReceipt` and `TimestampEncodingRejected` and `None` on local variants, recoverable by reference from `ClockError` via `ClockError::downcast_member_source::<ClockSubstituteError>()`.
//! - Named return aliases, constructor and state-transition parameter structs (omitting `Default` on every non-`Overrides` struct), and controllable advancing stateful `ClockPortSubstitute`:
//!   - Named return aliases `ClockPortSubstituteReturn` (`Result<ClockPortSubstitute, ClockSubstituteError>`) and `ClockSubstituteSnapshotReturn` (`Result<ClockSubstituteSnapshot, ClockSubstituteError>`), keeping every constructor and control signature free of inline `Result` compositions.
//!   - Constructor parameter struct `ClockPortSubstituteConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Hash` because `ClockDeclaration` does not implement `Hash`) holding `pub declaration: ClockDeclaration`, `pub initial_service_state: ClockSubstituteServiceState`, `pub initial_wall_unix_millis: u64`, `pub initial_monotonic_millis: u64`, `pub auto_step_millis: u64`, `pub couple_retry_wait_to_wall_clock: bool`, and `pub queued_faults: Vec<ClockSubstituteFault>` (a FIFO one-shot fault injection sequence where positional arrival order and repeated `ClockSubstituteFault` entries are semantically significant across consecutive retry attempts).
//!   - Point-in-time state snapshot `ClockSubstituteSnapshot` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub service_state: ClockSubstituteServiceState`, `pub current_wall_unix_millis: u64`, `pub current_monotonic_millis: u64`, `pub auto_step_millis: u64`, `pub couple_retry_wait_to_wall_clock: bool`, `pub queued_fault_count: usize`, `pub invocation_count: u64`, and `pub accumulated_retry_wait_millis: u64`.
//!   - Fixed single-struct control inputs `AdvanceSubstituteClockParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, holding `pub wall_delta_millis: u64` and `pub monotonic_delta_millis: u64`), `RegressSubstituteWallClockParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, holding `pub backward_delta_millis: u64`), `SetSubstituteServiceStateParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, holding `pub service_state: ClockSubstituteServiceState`), and `EnqueueSubstituteFaultParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, holding `pub fault: ClockSubstituteFault`).
//!   - Stateful port substitute `ClockPortSubstitute` (`Clone`, secret-free `std::fmt::Debug`, `Send + Sync + 'static`, implementing `IClockPort` from [`crate::port`]), constructed exclusively via `ClockPortSubstitute::try_new(params: ClockPortSubstituteConstructorParams) -> ClockPortSubstituteReturn` and exposing `declaration(&self) -> &ClockDeclaration`, `snapshot(&self) -> ClockSubstituteSnapshot`, `advance_clock(&self, params: AdvanceSubstituteClockParams) -> ClockSubstituteSnapshotReturn`, `regress_wall_clock(&self, params: RegressSubstituteWallClockParams) -> ClockSubstituteSnapshotReturn`, `set_service_state(&self, params: SetSubstituteServiceStateParams) -> ClockSubstituteSnapshot`, and `enqueue_fault(&self, params: EnqueueSubstituteFaultParams) -> ClockSubstituteSnapshotReturn`:
//!     - Holds immutable private `declaration: ClockDeclaration` alongside a single private `std::sync::Arc<std::sync::Mutex<ClockSubstituteStateCore>>` guarding mutable clocks, `service_state`, FIFO `std::collections::VecDeque<ClockSubstituteFault>`, `invocation_count`, and `accumulated_retry_wait_millis`.
//!       Rationale: cloning `ClockPortSubstitute` shares the single state core so downstream tests box `Box::new(substitute.clone())` into single-owner `ClockPortHandle` (`Box<dyn IClockPort>`) inside `WiredClockMember` and `CallClockDeps` from [`crate::call`] while retaining `substitute` to advance clocks, inject backward wall-clock skew or one-shot faults, and read `snapshot()` between stage calls with zero `Box<dyn Any>` downcasting and zero mock variants on `ClockIdentifier`.
//!     - Acquires its single private `Mutex` synchronously via `unwrap_or_else(std::sync::PoisonError::into_inner)`, validates all `u64::checked_add` and `u64::checked_sub` bounds before committing mutations, updates diagnostic counters (`invocation_count`, `accumulated_retry_wait_millis`) via `u64::saturating_add`, and drops the `MutexGuard` before returning (and inside `IClockPort::wait_retry`, before any `.await` or future completion).
//!       Rationale: single-lock synchronous critical sections with zero panicking operations and zero `.await` points eliminate lock-order deadlocks, `clippy::await_holding_lock` hazards, `unwrap`/`expect` calls, and unreachable lock-poisoning branches.
//!     - Implements both `IClockPort::read` (direct synchronous return, no future, no deadline) and `IClockPort::wait_retry` (deferred inside `Box::pin(async move { ... })` so dropping an unpolled `ClockCallFuture` causes ZERO state mutation, ZERO fault consumption, and ZERO clock advancement):
//!       - `IClockPort::read` enforces receipt-before-decode checks (`ResumeByKey` refusal, `!params.plan_params.requested_form.is_read()` refusal, and `accept_clock_forms` from [`crate::acceptance`]) and `ClockRequestProduct::decode_receipt` before fault consumption or clock advancement, resolves latched `FaultLatch(fault)` ahead of FIFO `queued_faults.pop_front()`, and evaluates `WallClockSample`, `MonotonicSample`, and `FreshnessWindowCheck` at current readings (then stepping both clocks by `auto_step_millis`).
//!       - `IClockPort::wait_retry` defers all receipt checks (`ResumeByKey` refusal, `params.plan_params.requested_form.is_read()` refusal, and `accept_clock_forms`), decoding, fault consumption, `invocation_count`, and clock advancement inside `Box::pin(async move { ... })`, executing `RetryBackoffWait` instantaneously when polled by advancing monotonic time by `computed_wait_millis` (plus `auto_step_millis`) and wall-clock time by `computed_wait_millis` when `couple_retry_wait_to_wall_clock` is `true` (or `0_u64` when `false`, plus `auto_step_millis`).
//!       Rationale: coupling `XA-10` retry waits into wall-clock time when enabled lets interleaved retry loops and `XA-06` `τ_soft` / lease-expiry wall-clock checks observe elapsed calendar time without manual `advance_clock` calls or wall-clock sleeps, while `regress_wall_clock` steps only `current_wall_unix_millis` backward so monotonic ticks remain strictly non-decreasing.
//! - Reusable four-slot `IClockPort` port-contract test runner (`run_clock_port_contract`, returning typed `Result` outcomes inside a named sendable future with zero `panic!`, `unwrap`, or `expect`):
//!   - Named return, sendable future, and function-pointer aliases: `ClockPortContractReturn` (`Result<ClockPortContractReport, ClockPortContractViolation>`), `ClockPortContractFuture<'a>` (`std::pin::Pin<Box<dyn std::future::Future<Output = ClockPortContractReturn> + Send + 'a>>`), and `RunClockPortContractFn` (`for<'a> fn(&'a ClockPortContractDeps, ClockPortContractParams, ClockPortContractPayload) -> ClockPortContractFuture<'a>`).
//!   - Uniquely owned thread-safe port-contract error `ClockPortContractViolation` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, omitting `Clone`, `Copy`, and `Hash` because `ClockError` from [`crate::error`] omits `Clone` and `Hash` and `IdempotencyPrimitiveError` and `ClockDeclarationError` omit `Hash`, with zero `Arc` or `Rc`), declaring closed variants sharing zero leading prefix word and zero trailing suffix word:
//!     - `UnwiredTargetIdentifier { identifier: ClockIdentifier }` — `params.identifier` is absent from `deps.call_deps.members`;
//!     - `MissingRequiredFaultProbe` — `params.fault_probe_mode == ClockFaultProbeMode::Mandatory` and `deps.pre_effect_fault_port.is_none()`;
//!     - `IdempotencyPrimitives { source: IdempotencyPrimitiveError }` — `StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`] rejected `payload.sample_key_issued_at_unix_millis` against `payload.base_idempotency_key`;
//!     - `PositiveInvocationFailed { form: ClockRequestForm, error: ClockError }` — valid request under an accepted `ClockRequestForm` returned `Err(error)` across `read_clock`/`wait_clock_retry` or direct `IClockPort::read`/`IClockPort::wait_retry`;
//!     - `ClockDeclaration { source: ClockDeclarationError }` — emitted `ClockTimestampProduct` failed `ClockTimestampProduct::decode_receipt` conformance verification (or probe request encoding returned `Err(source)`);
//!     - `ReceiptRefusalViolated { attempted_form: ClockRequestForm }` — stage-scope operation denial, widened `ClockAuthorityScope`, undeclared `ClockRequestForm` profile, or stage-plan versus input-product form divergence failed to refuse fail-closed on `accept_clock_forms` with `Err(ClockCompositionRefusal)` (`refused_slot() == CLOCK_REQUEST_INPUT_SLOT`, never taking `ClockInvocationEnvelope::ResumeByKey`), or any of those probes, cross-method dispatch (`RetryBackoffWait` sent to `read_clock`/`IClockPort::read` or `is_read()` sent to `wait_clock_retry`/`IClockPort::wait_retry`), or `ClockInvocationEnvelope::ResumeByKey` failed to refuse fail-closed before decode across `read_clock`/`wait_clock_retry` or direct `IClockPort::read`/`IClockPort::wait_retry` with `Err(ClockError)` pairing `ClockDisposition::ValueRefusal` and `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }`;
//!     - `MalformedInputMisclassified { accepted_form: ClockRequestForm, observed_disposition: Option<ClockDisposition> }` — corrupt `ClockRequestProduct` from `generate_malformed_clock_request_products` under an accepted `ClockRequestForm` failed to return `Err(ClockError)` with `ClockDisposition::ValueRefusal`, `error.refusal_detail().is_none()`, and `error.member_source().is_some()`;
//!     - `MonotonicRegressionObserved { previous_millis: u64, observed_millis: u64 }` — sequential `MonotonicSample` readings or pre-/post-`RetryBackoffWait` monotonic samples regressed (`observed_millis < previous_millis`);
//!     - `FreshnessTransitionViolated { bounds: FreshnessWindowBounds, expected_verdict: ClockFreshnessVerdict, observed_verdict: ClockFreshnessVerdict }` — `FreshnessWindowCheck(bounds)` echoed a mismatched anchor or `require_nonzero_unix_anchor` flag or yielded `observed_verdict != expected_verdict` across `FreshWithinWindow`, `StalePastWindow`, or `ClockRegressionDetected` probes;
//!     - `RetryWaitAccountingViolated { bounds: RetryBackoffBounds, expected_wait_millis: u64, observed_wait_millis: u64 }` — `RetryBackoffWait(bounds)` completed with `waited_millis != expected_wait_millis`;
//!     - `OuterEdgeFaultMisclassified { form: ClockRequestForm, observed_disposition: Option<ClockDisposition> }` — `deps.pre_effect_fault_port` failed to return `Err(ClockError)` with `ClockDisposition::PreEffectFailure`, `error.refusal_detail().is_none()`, and `error.member_source().is_some()` (testing out-of-range/pre-epoch clock fault on `IClockPort::read` — never expecting `CallDeadlineExceeded` or `TimerUnavailable` on reads — and deadline-elapsed fault on `IClockPort::wait_retry`).
//!   - Four-slot port-contract input and report structs:
//!     - `ClockPortContractDeps` (omitting `Default` and `Clone`, implementing secret-free `std::fmt::Debug` exposing `call_deps` and `has_pre_effect_fault_port` via `DebugStruct::finish_non_exhaustive` because `IClockPort` imposes no `Debug` supertrait on `ClockPortHandle`) holding `pub call_deps: CallClockDeps` from [`crate::call`] and `pub pre_effect_fault_port: Option<ClockPortHandle>`;
//!       Rationale: typing `ClockPortContractDeps` exclusively over dynamically dispatchable `CallClockDeps` and `Option<ClockPortHandle>` (`Box<dyn IClockPort>`) lets `clock-port` run `run_clock_port_contract` over `ClockPortSubstitute` and lets `adapter-clock-os` run the identical runner over deterministic local fixtures and out-of-band live OS handles.
//!     - `ClockPortContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub identifier: ClockIdentifier`, `pub sample_count_per_form: std::num::NonZeroUsize`, `pub deterministic_seed: u64`, and `pub fault_probe_mode: ClockFaultProbeMode`;
//!     - `ClockPortContractPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub base_idempotency_key: StageIdempotencyKey` and `pub sample_key_issued_at_unix_millis: u64`;
//!     - `ClockPortContractReport` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub verified_member: ClockIdentifier`, `pub verified_form_count: usize`, `pub positive_sample_count: usize`, `pub refusal_check_count: usize`, `pub state_transition_check_count: usize`, and `pub fault_probe_check_count: usize` (accumulated via `usize::saturating_add`).
//!   - Primary port-contract runner `run_clock_port_contract<'a>(deps: &'a ClockPortContractDeps, params: ClockPortContractParams, payload: ClockPortContractPayload) -> ClockPortContractFuture<'a>`, verifying multi-sample positive responses and receipt decoding (`generate_valid_clock_request_products`), receipt-before-decode and cross-method refusals across `accept_clock_forms`, `read_clock`/`wait_clock_retry`, and direct `IClockPort::read`/`IClockPort::wait_retry`,
//!     malformed-encoding `ValueRefusal`s (`generate_malformed_clock_request_products`), monotonic non-regression, `XA-06` `FreshWithinWindow` / `StalePastWindow` / `ClockRegressionDetected` freshness transitions anchored to the port's own sampled readings, `XA-10` `RetryBackoffWait` duration and monotonic-advancement invariants, and outer-edge `PreEffectFailure` classification on `pre_effect_fault_port` (out-of-range/pre-epoch fault on reads, never expecting `CallDeadlineExceeded` or `TimerUnavailable` on reads; deadline-elapsed fault on waits).
//! - Owned-object `Option`-override builders and standalone function mock (enums and constants take no builder):
//!   - `ClockPortSubstituteConstructorParamsOverrides` (`Default`, `Clone`, `Debug`), `build_clock_port_substitute_constructor_params(overrides: ClockPortSubstituteConstructorParamsOverrides) -> ClockPortSubstituteConstructorParams`, and `build_clock_port_substitute(overrides: ClockPortSubstituteConstructorParamsOverrides) -> ClockPortSubstitute`
//!     (constructing a real `ClockPortSubstitute` via `ClockPortSubstitute::try_new`, defaulting `declaration` to a four-form `ClockAuthorityScope::WallAndMonotonicReadAndWait` `ClockDeclaration` in strictly ascending `Ord` order across `WallClockSample`, `MonotonicSample`, `FreshnessWindowCheck(build_freshness_window_bounds(Default::default()))`, and `RetryBackoffWait(build_retry_backoff_bounds(Default::default()))`, `initial_service_state` to `ClockSubstituteServiceState::Operational`, `initial_wall_unix_millis` to `DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS`, `initial_monotonic_millis` to `DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS`, `auto_step_millis` to `DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS`, `couple_retry_wait_to_wall_clock` to `true`, and `queued_faults` to `Vec::new()`);
//!   - `ClockSubstituteSnapshotOverrides` (`Default`, `Clone`, `Copy`, `Debug`) and `build_clock_substitute_snapshot(overrides: ClockSubstituteSnapshotOverrides) -> ClockSubstituteSnapshot`;
//!   - `AdvanceSubstituteClockParamsOverrides` (`Default`, `Clone`, `Copy`, `Debug`) and `build_advance_substitute_clock_params(overrides: AdvanceSubstituteClockParamsOverrides) -> AdvanceSubstituteClockParams` (defaulting `wall_delta_millis` and `monotonic_delta_millis` to `1_000_u64`);
//!   - `RegressSubstituteWallClockParamsOverrides` (`Default`, `Clone`, `Copy`, `Debug`) and `build_regress_substitute_wall_clock_params(overrides: RegressSubstituteWallClockParamsOverrides) -> RegressSubstituteWallClockParams` (defaulting `backward_delta_millis` to `500_u64`);
//!   - `SetSubstituteServiceStateParamsOverrides` (`Default`, `Clone`, `Copy`, `Debug`) and `build_set_substitute_service_state_params(overrides: SetSubstituteServiceStateParamsOverrides) -> SetSubstituteServiceStateParams` (defaulting `service_state` to `ClockSubstituteServiceState::Operational`);
//!   - `EnqueueSubstituteFaultParamsOverrides` (`Default`, `Clone`, `Copy`, `Debug`) and `build_enqueue_substitute_fault_params(overrides: EnqueueSubstituteFaultParamsOverrides) -> EnqueueSubstituteFaultParams` (defaulting `fault` to `ClockSubstituteFault::DeadlineElapsed`);
//!   - `ClockPortContractDepsOverrides` (`Default`, holding `pub call_deps: Option<CallClockDeps>` and `pub pre_effect_fault_port: Option<Option<ClockPortHandle>>`) and `build_clock_port_contract_deps(overrides: ClockPortContractDepsOverrides) -> ClockPortContractDeps` (defaulting `call_deps` to an operational four-form `ClockPortSubstitute` wired with its own `declaration().clone()` via `build_wired_clock_member` and `build_call_clock_deps` from [`crate::call`], and `pre_effect_fault_port` to `Some(Box::new(...))` carrying a latched `ClockSubstituteFault::SourceUnavailable` `ClockPortSubstitute`);
//!   - `ClockPortContractParamsOverrides` (`Default`, `Clone`, `Copy`, `Debug`) and `build_clock_port_contract_params(overrides: ClockPortContractParamsOverrides) -> ClockPortContractParams` (defaulting `identifier` to `ClockIdentifier::OsClock`, `sample_count_per_form` to `DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM`, `deterministic_seed` to `DEFAULT_CLOCK_CONTRACT_SEED`, and `fault_probe_mode` to `ClockFaultProbeMode::Mandatory`);
//!   - `ClockPortContractPayloadOverrides` (`Default`, `Clone`, `Copy`, `Debug`) and `build_clock_port_contract_payload(overrides: ClockPortContractPayloadOverrides) -> ClockPortContractPayload` (defaulting `base_idempotency_key` via `build_stage_idempotency_key(Default::default())` from [`boundary_wrappers::idempotency_primitives`] and `sample_key_issued_at_unix_millis` to `base_idempotency_key.issued_at_unix_millis()`);
//!   - `ClockPortContractReportOverrides` (`Default`, `Clone`, `Copy`, `Debug`) and `build_clock_port_contract_report(overrides: ClockPortContractReportOverrides) -> ClockPortContractReport`;
//!   - Production-typed standalone function mock `mock_run_clock_port_contract<'a>(_deps: &'a ClockPortContractDeps, _params: ClockPortContractParams, _payload: ClockPortContractPayload) -> ClockPortContractFuture<'a>` satisfying `RunClockPortContractFn` with zero extra parameters and resolving via `Box::pin(std::future::ready(Ok(build_clock_port_contract_report(Default::default()))))`.
//!
//! Requirements:
//! - `XA-06@v3`
//! - `XA-10@v3`
//!
//! Coupled: clock-port/{declaration,error,port,acceptance,call,port_substitute}
//!
//! Branches (`ClockSubstituteFault::name`):
//! - `BRANCH-SUBSTITUTE-FAULT-SPELLING@v2`: Condition: `self` is any closed `ClockSubstituteFault` variant (`SourceUnavailable`, `DeadlineElapsed`, or `ReadingCorrupted`). Decision: exhaustive `match` maps each variant to `"source_unavailable"`, `"deadline_elapsed"`, or `"reading_corrupted"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`ClockSubstituteFault::disposition`):
//! - `BRANCH-SUBSTITUTE-FAULT-PRE-EFFECT-DISPOSITION@v2`: Condition: `self` is `SourceUnavailable` or `DeadlineElapsed`. Decision: exhaustive `match` classifies outer-edge OS clock/timer unavailability and elapsed operational deadline as pre-effect failures leaving zero irreversible effect and zero store custody. Dependency: none. Outcome: returns `ClockDisposition::PreEffectFailure`.
//! - `BRANCH-SUBSTITUTE-FAULT-VALUE-REFUSAL-DISPOSITION`: Condition: `self` is `ReadingCorrupted`. Decision: exhaustive `match` classifies post-sample out-of-bounds or completion-regressed reading rejection as a value refusal. Dependency: none. Outcome: returns `ClockDisposition::ValueRefusal`.
//!
//! Branches (`ClockSubstituteServiceState::name`):
//! - `BRANCH-SUBSTITUTE-SERVICE-STATE-OPERATIONAL`: Condition: `self` is `ClockSubstituteServiceState::Operational`. Decision: exhaustive `match` maps the healthy advancing service state to `"operational"`. Dependency: none. Outcome: returns `"operational"`.
//! - `BRANCH-SUBSTITUTE-SERVICE-STATE-FAULT-LATCH@v2`: Condition: `self` is `ClockSubstituteServiceState::FaultLatch(fault)`. Decision: exhaustive `match` delegates canonical spelling lookup to `fault.name()`. Dependency: `ClockSubstituteFault::name`. Outcome: returns `fault.name()` (`"source_unavailable"`, `"deadline_elapsed"`, or `"reading_corrupted"`).
//!
//! Branches (`ClockFaultProbeMode::name`):
//! - `BRANCH-FAULT-PROBE-MODE-SPELLING`: Condition: `self` is any closed `ClockFaultProbeMode` variant (`Mandatory` or `OmittedForLiveService`). Decision: exhaustive `match` maps `Mandatory` to `"mandatory"` and `OmittedForLiveService` to `"omitted_for_live_service"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`ClockPortSubstitute::try_new`):
//! - `BRANCH-SUBSTITUTE-TRY-NEW-ZERO-WALL-CLOCK`: Condition: `params.initial_wall_unix_millis < MIN_WALL_CLOCK_UNIX_MILLIS` (`0_u64`). Decision: rejects zero wall-clock Unix epoch timestamp prior to state allocation. Dependency: none. Outcome: returns `Err(ClockSubstituteError::ZeroInitialWallClock)`.
//! - `BRANCH-SUBSTITUTE-TRY-NEW-TIMESTAMP-OUT-OF-BOUNDS`: Condition: `params.initial_wall_unix_millis >= MIN_WALL_CLOCK_UNIX_MILLIS` and at least one of `params.initial_wall_unix_millis`, `params.initial_monotonic_millis`, or `params.auto_step_millis` (checked in that order) exceeds `MAX_REPRESENTABLE_CLOCK_MILLIS`.
//!   Decision: rejects initial clock reading or per-sample step exceeding non-negative signed-64-bit millisecond representation. Dependency: none. Outcome: returns `Err(ClockSubstituteError::TimestampOutOfBounds { actual_millis, max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS })` carrying the offending field value.
//! - `BRANCH-SUBSTITUTE-TRY-NEW-FAULT-QUEUE-OVERFLOW`: Condition: `params.initial_wall_unix_millis` lies in `MIN_WALL_CLOCK_UNIX_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS`, `params.initial_monotonic_millis` and `params.auto_step_millis` lie in `0..=MAX_REPRESENTABLE_CLOCK_MILLIS`, and `params.queued_faults.len() > MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS` (`64`).
//!   Decision: refuses initial one-shot fault queue exceeding `MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS`. Dependency: `Vec::len`. Outcome: returns `Err(ClockSubstituteError::FaultQueueOverflow { actual_count: params.queued_faults.len(), max_count: MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS })`.
//! - `BRANCH-SUBSTITUTE-TRY-NEW-VALID`: Condition: `params.initial_wall_unix_millis` lies in `MIN_WALL_CLOCK_UNIX_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS`, `params.initial_monotonic_millis` and `params.auto_step_millis` lie in `0..=MAX_REPRESENTABLE_CLOCK_MILLIS`, and `params.queued_faults.len() <= MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS`.
//!   Decision: initializes `ClockPortSubstitute` storing `params.declaration` alongside a single `std::sync::Arc<std::sync::Mutex<...>>` state core holding `params.initial_service_state`, initial readings, `params.auto_step_millis`, `params.couple_retry_wait_to_wall_clock`, FIFO `std::collections::VecDeque::from(params.queued_faults)`, `invocation_count == 0_u64`, and `accumulated_retry_wait_millis == 0_u64`.
//!   Dependency: `std::collections::VecDeque::from`, `std::sync::Mutex::new`, and `std::sync::Arc::new`. Outcome: returns `Ok(ClockPortSubstitute)`.
//!
//! Branches (`ClockPortSubstitute::declaration`):
//! - `BRANCH-SUBSTITUTE-INSPECT-DECLARATION`: Condition: `ClockPortSubstitute` borrowed by shared reference. Decision: borrows the immutable holder-scoped `ClockDeclaration` in place without locking mutable clock state. Dependency: none. Outcome: returns `&ClockDeclaration`.
//!
//! Branches (`ClockPortSubstitute::snapshot`):
//! - `BRANCH-SUBSTITUTE-SNAPSHOT`: Condition: `ClockPortSubstitute` borrowed by shared reference. Decision: acquires the single private state `Mutex` synchronously via `unwrap_or_else(std::sync::PoisonError::into_inner)`, copies all current clock, service-state, queue-depth, and diagnostic counter fields into `ClockSubstituteSnapshot`, and drops the guard before returning. Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, and `std::collections::VecDeque::len`. Outcome: returns `ClockSubstituteSnapshot`.
//!
//! Branches (`ClockPortSubstitute::advance_clock`):
//! - `BRANCH-SUBSTITUTE-ADVANCE-OVERFLOW`: Condition: under the single private lock, `current_wall_unix_millis.checked_add(params.wall_delta_millis)` returns `None` or exceeds `MAX_REPRESENTABLE_CLOCK_MILLIS`, or `current_monotonic_millis.checked_add(params.monotonic_delta_millis)` returns `None` or exceeds `MAX_REPRESENTABLE_CLOCK_MILLIS` (evaluated wall-clock first, monotonic second).
//!   Decision: refuses forward clock step overflowing `MAX_REPRESENTABLE_CLOCK_MILLIS` and leaves both `current_wall_unix_millis` and `current_monotonic_millis` unchanged. Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, and `u64::checked_add`. Outcome: returns `Err(ClockSubstituteError::ClockStepOverflow { base_millis, delta_millis, max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS })`.
//! - `BRANCH-SUBSTITUTE-ADVANCE-VALID`: Condition: both `current_wall_unix_millis.checked_add(params.wall_delta_millis)` and `current_monotonic_millis.checked_add(params.monotonic_delta_millis)` yield values `<= MAX_REPRESENTABLE_CLOCK_MILLIS`.
//!   Decision: atomically commits the non-decreasing wall-clock and monotonic readings under the single private lock without OS sleeps. Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, and `u64::checked_add`. Outcome: returns `Ok(ClockSubstituteSnapshot)` reflecting the advanced timestamps.
//!
//! Branches (`ClockPortSubstitute::regress_wall_clock`):
//! - `BRANCH-SUBSTITUTE-REGRESS-ZERO-DELTA`: Condition: `params.backward_delta_millis == 0_u64`. Decision: refuses zero-millisecond backward step so wall-clock regression transitions always represent a strict backward skew. Dependency: none. Outcome: returns `Err(ClockSubstituteError::ZeroWallRegressionDelta)`.
//! - `BRANCH-SUBSTITUTE-REGRESS-BELOW-FLOOR`: Condition: `params.backward_delta_millis >= 1_u64` and `current_wall_unix_millis.checked_sub(params.backward_delta_millis)` returns `None` or a value `< MIN_WALL_CLOCK_UNIX_MILLIS`.
//!   Decision: refuses backward wall-clock step underflowing `MIN_WALL_CLOCK_UNIX_MILLIS` while leaving `current_wall_unix_millis` and `current_monotonic_millis` unchanged. Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, and `u64::checked_sub`. Outcome: returns `Err(ClockSubstituteError::WallRegressionBelowFloor { current_wall_unix_millis, backward_delta_millis: params.backward_delta_millis, min_wall_unix_millis: MIN_WALL_CLOCK_UNIX_MILLIS })`.
//! - `BRANCH-SUBSTITUTE-REGRESS-VALID`: Condition: `params.backward_delta_millis >= 1_u64` and `current_wall_unix_millis.checked_sub(params.backward_delta_millis)` returns `Some(regressed_wall_unix_millis)` with `regressed_wall_unix_millis >= MIN_WALL_CLOCK_UNIX_MILLIS`.
//!   Decision: steps `current_wall_unix_millis` backward to `regressed_wall_unix_millis` to simulate `XA-06` calendar wall-clock skew while preserving `current_monotonic_millis` unchanged. Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, and `u64::checked_sub`. Outcome: returns `Ok(ClockSubstituteSnapshot)` with regressed `current_wall_unix_millis` and unchanged `current_monotonic_millis`.
//!
//! Branches (`ClockPortSubstitute::set_service_state`):
//! - `BRANCH-SUBSTITUTE-SET-SERVICE-STATE`: Condition: caller supplies any `params: SetSubstituteServiceStateParams` (`Operational` or `FaultLatch(fault)`). Decision: replaces `service_state` under the single private lock without altering clock readings or `queued_faults`. Dependency: `std::sync::Mutex::lock` and `std::sync::PoisonError::into_inner`. Outcome: returns the updated `ClockSubstituteSnapshot`.
//!
//! Branches (`ClockPortSubstitute::enqueue_fault`):
//! - `BRANCH-SUBSTITUTE-ENQUEUE-FAULT-OVERFLOW`: Condition: `queued_faults.len() >= MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS` (`64`). Decision: refuses unbounded one-shot fault queue growth without mutating `queued_faults`, reporting `queued_faults.len().saturating_add(1)`. Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `std::collections::VecDeque::len`, and `usize::saturating_add`. Outcome: returns `Err(ClockSubstituteError::FaultQueueOverflow { actual_count, max_count: MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS })`.
//! - `BRANCH-SUBSTITUTE-ENQUEUE-FAULT-VALID`: Condition: `queued_faults.len() < MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS`. Decision: pushes `params.fault` onto the back of FIFO `queued_faults` under the single private lock. Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, and `std::collections::VecDeque::push_back`. Outcome: returns `Ok(ClockSubstituteSnapshot)` with incremented `queued_fault_count`.
//!
//! Branches (`ClockPortSubstitute::fmt` for `std::fmt::Debug`):
//! - `BRANCH-SUBSTITUTE-DEBUG`: Condition: `ClockPortSubstitute` formatted via `std::fmt::Debug`. Decision: formats secret-free diagnostics-only struct output carrying `self.declaration` and `self.snapshot()` without exposing raw `Arc` or `Mutex` internals. Dependency: `ClockPortSubstitute::snapshot`, `std::fmt::Formatter::debug_struct`, `std::fmt::DebugStruct::field`, and `std::fmt::DebugStruct::finish`. Outcome: writes the diagnostic struct summary and returns `std::fmt::Result`.
//!
//! Branches (`ClockSubstituteError::fmt` for `std::fmt::Display`):
//! - `BRANCH-SUBSTITUTE-ERROR-DISPLAY`: Condition: any `ClockSubstituteError` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats secret-free diagnostics-only failure context rendering closed identifiers exclusively via `ClockSubstituteFault::name`, `ClockSubstituteFault::disposition`, `ClockDisposition::name`, and `ClockOperationKind::name` alongside numeric bound values and underlying `ClockDeclarationError` `Display` text (never `Debug` text).
//!   Dependency: `ClockSubstituteFault::name`, `ClockSubstituteFault::disposition`, `ClockDisposition::name`, `ClockOperationKind::name`, `ClockDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`. Outcome: writes the diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`ClockSubstituteError::source` for `std::error::Error`):
//! - `BRANCH-SUBSTITUTE-ERROR-SOURCE-DECLARATION`: Condition: `self` matches `ClockSubstituteError::MalformedRequestReceipt { source }` or `ClockSubstituteError::TimestampEncodingRejected { source }`. Decision: exposes the underlying `ClockDeclarationError` reference for standard error-chain traversal. Dependency: none. Outcome: returns `Some(source)` as `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-SUBSTITUTE-ERROR-SOURCE-NONE`: Condition: `self` matches `ZeroInitialWallClock`, `TimestampOutOfBounds { .. }`, `FaultQueueOverflow { .. }`, `ClockStepOverflow { .. }`, `ZeroWallRegressionDelta`, `WallRegressionBelowFloor { .. }`, or `InjectedFaultTriggered { .. }`. Decision: reports no nested error cause on local substitute validation or injected-fault variants. Dependency: none. Outcome: returns `None`.
//!
//! Branches (`<ClockPortSubstitute as IClockPort>::read`):
//! - `BRANCH-SUBSTITUTE-READ-RESUME-BY-KEY-REFUSED`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::ResumeByKey`.
//!   Decision: exhaustive `match` on `payload.envelope` refuses key-only store-custody resume on non-irreversible `clock-port` fail-closed on receipt before form acceptance, fault consumption, or clock advancement, incrementing `invocation_count` via `u64::saturating_add(1)` inside a synchronous lock block.
//!   Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `u64::saturating_add`, and `ClockError::new`.
//!   Outcome: synchronously returns `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-SUBSTITUTE-READ-WAIT-FORM-REFUSED`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::Fresh(_)` and `!params.plan_params.requested_form.is_read()` (`ClockRequestForm::RetryBackoffWait`).
//!   Decision: refuses deadlined retry-wait forms on direct synchronous `IClockPort::read` fail-closed on receipt before form acceptance, decoding, fault consumption, or clock advancement, incrementing `invocation_count` via `u64::saturating_add(1)`.
//!   Dependency: `ClockRequestForm::is_read`, `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `u64::saturating_add`, and `ClockError::new`.
//!   Outcome: synchronously returns `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-SUBSTITUTE-READ-RECEIPT-FORM-REFUSED`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::Fresh(request_product)`, `params.plan_params.requested_form.is_read()` holds, and `accept_clock_forms` returns `Err(_composition_refusal)`.
//!   Decision: refuses stage-scope denial, authority widening, undeclared form, or stage-plan versus input-product form divergence fail-closed on receipt before calling `ClockRequestProduct::decode_receipt`, consuming `queued_faults`, or advancing clocks, incrementing `invocation_count` via `u64::saturating_add(1)`.
//!   Dependency: `ClockRequestForm::is_read`, `ClockRequestProduct::form`, `accept_clock_forms`, `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `u64::saturating_add`, and `ClockError::new`.
//!   Outcome: synchronously returns `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-SUBSTITUTE-READ-DECODE-VALUE-REFUSAL`: Condition: `accept_clock_forms` returns `Ok(accepted_forms)` and `request_product.decode_receipt(accepted_forms.accepted_request_form)` returns `Err(source)`.
//!   Decision: surfaces malformed or out-of-bounds canonical request bytes fail-closed as `ClockDisposition::ValueRefusal` carrying `ClockSubstituteError::MalformedRequestReceipt { source }` via `ClockErrorCause::from_member_error`, incrementing `invocation_count` via `u64::saturating_add(1)` without consuming `queued_faults` or mutating clocks.
//!   Dependency: `accept_clock_forms`, `ClockRequestProduct::decode_receipt`, `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `u64::saturating_add`, `ClockErrorCause::from_member_error`, and `ClockError::new`.
//!   Outcome: synchronously returns `Err(ClockError)` (`ClockDisposition::ValueRefusal`, opaque `ClockSubstituteError::MalformedRequestReceipt { source }`).
//! - `BRANCH-SUBSTITUTE-READ-PRE-EFFECT-FAULT`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed, and active fault resolution selects `ClockSubstituteFault::SourceUnavailable` or `ClockSubstituteFault::DeadlineElapsed` (from latched `ClockSubstituteServiceState::FaultLatch(fault)` without popping `queued_faults`, or from `queued_faults.pop_front()` when `service_state` is `Operational`).
//!   Decision: classifies the injected fault via `fault.disposition()` (`ClockDisposition::PreEffectFailure`), increments `invocation_count` via `u64::saturating_add(1)`, and leaves `current_wall_unix_millis` and `current_monotonic_millis` unchanged.
//!   Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `std::collections::VecDeque::pop_front`, `u64::saturating_add`, `ClockRequestForm::operation_kind`, `ClockSubstituteFault::disposition`, `ClockErrorCause::from_member_error`, and `ClockError::new`.
//!   Outcome: synchronously returns `Err(ClockError)` (`ClockDisposition::PreEffectFailure`, opaque `ClockSubstituteError::InjectedFaultTriggered { fault, operation }`).
//! - `BRANCH-SUBSTITUTE-READ-CORRUPTED-READING-REFUSED`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed, and active fault resolution selects `ClockSubstituteFault::ReadingCorrupted`.
//!   Decision: exercises post-sample [`crate::declaration`] validation by attempting `ClockTimestampProduct::encode` over a corrupted raw view (`WallClock { unix_millis: 0_u64 }`, `Monotonic { monotonic_millis: u64::MAX }`, or `FreshnessEvaluated` with `evaluated_unix_millis: 0_u64`), increments `invocation_count` via `u64::saturating_add(1)`, and leaves stored clocks unchanged.
//!   Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `std::collections::VecDeque::pop_front`, `u64::saturating_add`, `ClockTimestampProduct::encode`, `ClockSubstituteFault::disposition`, `ClockErrorCause::from_member_error`, and `ClockError::new`.
//!   Outcome: synchronously returns `Err(ClockError)` (`ClockDisposition::ValueRefusal`, opaque `ClockSubstituteError::TimestampEncodingRejected { source }`).
//! - `BRANCH-SUBSTITUTE-READ-STEP-OVERFLOW-REFUSED`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed, no fault is active, and checked post-sample `auto_step_millis` addition overflows `u64` or exceeds `MAX_REPRESENTABLE_CLOCK_MILLIS`.
//!   Decision: refuses clock wrap-around fail-closed before mutating `current_wall_unix_millis` or `current_monotonic_millis`, incrementing `invocation_count` via `u64::saturating_add(1)`.
//!   Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `u64::checked_add`, `u64::saturating_add`, `ClockErrorCause::from_member_error`, and `ClockError::new`.
//!   Outcome: synchronously returns `Err(ClockError)` (`ClockDisposition::ValueRefusal`, opaque `ClockSubstituteError::ClockStepOverflow { base_millis, delta_millis, max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS }`).
//! - `BRANCH-SUBSTITUTE-READ-WALL-CLOCK-SAMPLE`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed with `ClockRequestView::WallClockSample`, no fault is active, and post-sample `auto_step_millis` addition stays within `MAX_REPRESENTABLE_CLOCK_MILLIS`.
//!   Decision: samples `unix_millis = current_wall_unix_millis`, encodes `ClockTimestampView::WallClock { unix_millis }` under `ClockTimestampForm::WallClock`, advances both clocks by `auto_step_millis`, and increments `invocation_count` via `u64::saturating_add(1)`.
//!   Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `u64::checked_add`, `u64::saturating_add`, and `ClockTimestampProduct::encode`.
//!   Outcome: synchronously returns `Ok(ClockTimestampProduct)` carrying `ClockTimestampForm::WallClock`.
//! - `BRANCH-SUBSTITUTE-READ-MONOTONIC-SAMPLE`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed with `ClockRequestView::MonotonicSample`, no fault is active, and post-sample `auto_step_millis` addition stays within `MAX_REPRESENTABLE_CLOCK_MILLIS`.
//!   Decision: samples `monotonic_millis = current_monotonic_millis`, encodes `ClockTimestampView::Monotonic { monotonic_millis }` under `ClockTimestampForm::Monotonic`, advances both clocks by `auto_step_millis`, and increments `invocation_count` via `u64::saturating_add(1)`.
//!   Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `u64::checked_add`, `u64::saturating_add`, and `ClockTimestampProduct::encode`.
//!   Outcome: synchronously returns `Ok(ClockTimestampProduct)` carrying `ClockTimestampForm::Monotonic`.
//! - `BRANCH-SUBSTITUTE-READ-FRESHNESS-WINDOW-CHECK`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed with `ClockRequestForm::FreshnessWindowCheck(bounds)` and `ClockRequestView::FreshnessWindowCheck { anchor_millis, require_nonzero_unix_anchor }`, no fault is active, and post-sample `auto_step_millis` addition stays within `MAX_REPRESENTABLE_CLOCK_MILLIS`.
//!   Decision: evaluates `bounds.evaluate_freshness(EvaluateFreshnessParams { anchor_millis, evaluated_millis, require_nonzero_unix_anchor })` using `current_wall_unix_millis` when `require_nonzero_unix_anchor` is `true` and `current_monotonic_millis` when `false`, encodes `ClockTimestampView::FreshnessEvaluated` under `ClockTimestampForm::FreshnessEvaluated(bounds)`, advances both clocks by `auto_step_millis`, and increments `invocation_count` via `u64::saturating_add(1)`.
//!   Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `FreshnessWindowBounds::evaluate_freshness`, `u64::checked_add`, `u64::saturating_add`, and `ClockTimestampProduct::encode`.
//!   Outcome: synchronously returns `Ok(ClockTimestampProduct)` carrying `ClockTimestampForm::FreshnessEvaluated(bounds)`.
//!
//! Branches (`<ClockPortSubstitute as IClockPort>::wait_retry`):
//! - `BRANCH-SUBSTITUTE-WAIT-DROP-UNPOLLED-NO-MUTATION`: Condition: caller constructs `ClockCallFuture` via `wait_retry` and drops it without polling.
//!   Decision: all receipt checks, decoding, lock acquisition, fault consumption, `invocation_count`, `accumulated_retry_wait_millis`, and clock advancement live inside `Box::pin(async move { ... })`, so dropping an unpolled future executes zero work.
//!   Dependency: `Box::pin`. Outcome: returns no value and leaves `snapshot()` (`invocation_count`, `queued_fault_count`, `current_wall_unix_millis`, `current_monotonic_millis`, `accumulated_retry_wait_millis`) completely unchanged.
//! - `BRANCH-SUBSTITUTE-WAIT-RESUME-BY-KEY-REFUSED`: Condition: future is polled and `payload.envelope` matches `ClockInvocationEnvelope::ResumeByKey`.
//!   Decision: exhaustive `match` on `payload.envelope` refuses key-only store-custody resume on non-irreversible `clock-port` fail-closed on receipt before form acceptance, fault consumption, or clock advancement, incrementing `invocation_count` via `u64::saturating_add(1)`.
//!   Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `u64::saturating_add`, and `ClockError::new`.
//!   Outcome: resolves to `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-SUBSTITUTE-WAIT-READ-FORM-REFUSED`: Condition: future is polled, `payload.envelope` matches `ClockInvocationEnvelope::Fresh(_)`, and `params.plan_params.requested_form.is_read()` holds (`WallClockSample`, `MonotonicSample`, or `FreshnessWindowCheck`).
//!   Decision: refuses direct time-read forms on `IClockPort::wait_retry` fail-closed on receipt before form acceptance, decoding, fault consumption, or clock advancement, incrementing `invocation_count` via `u64::saturating_add(1)`.
//!   Dependency: `ClockRequestForm::is_read`, `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `u64::saturating_add`, and `ClockError::new`.
//!   Outcome: resolves to `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-SUBSTITUTE-WAIT-RECEIPT-FORM-REFUSED`: Condition: future is polled, `payload.envelope` matches `ClockInvocationEnvelope::Fresh(request_product)`, `!params.plan_params.requested_form.is_read()` holds, and `accept_clock_forms` returns `Err(_composition_refusal)`.
//!   Decision: refuses stage-scope denial, authority widening, undeclared form, or stage-plan versus input-product form divergence fail-closed on receipt before calling `ClockRequestProduct::decode_receipt`, consuming `queued_faults`, or advancing clocks, incrementing `invocation_count` via `u64::saturating_add(1)`.
//!   Dependency: `ClockRequestForm::is_read`, `ClockRequestProduct::form`, `accept_clock_forms`, `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `u64::saturating_add`, and `ClockError::new`.
//!   Outcome: resolves to `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-SUBSTITUTE-WAIT-DECODE-VALUE-REFUSAL`: Condition: future is polled, `accept_clock_forms` returns `Ok(accepted_forms)`, and `request_product.decode_receipt(accepted_forms.accepted_request_form)` returns `Err(source)`.
//!   Decision: surfaces malformed or out-of-bounds canonical request bytes fail-closed as `ClockDisposition::ValueRefusal` carrying `ClockSubstituteError::MalformedRequestReceipt { source }` via `ClockErrorCause::from_member_error`, incrementing `invocation_count` via `u64::saturating_add(1)` without consuming `queued_faults` or mutating clocks.
//!   Dependency: `accept_clock_forms`, `ClockRequestProduct::decode_receipt`, `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `u64::saturating_add`, `ClockErrorCause::from_member_error`, and `ClockError::new`.
//!   Outcome: resolves to `Err(ClockError)` (`ClockDisposition::ValueRefusal`, opaque `ClockSubstituteError::MalformedRequestReceipt { source }`).
//! - `BRANCH-SUBSTITUTE-WAIT-PRE-EFFECT-FAULT`: Condition: future is polled, `accept_clock_forms` and `request_product.decode_receipt` succeed, and active fault resolution selects `ClockSubstituteFault::SourceUnavailable` or `ClockSubstituteFault::DeadlineElapsed`.
//!   Decision: classifies the outer-edge process-boundary fault via `fault.disposition()` (`ClockDisposition::PreEffectFailure`), increments `invocation_count` via `u64::saturating_add(1)`, and leaves `current_wall_unix_millis` and `current_monotonic_millis` unchanged.
//!   Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `std::collections::VecDeque::pop_front`, `u64::saturating_add`, `ClockRequestForm::operation_kind`, `ClockSubstituteFault::disposition`, `ClockErrorCause::from_member_error`, and `ClockError::new`.
//!   Outcome: resolves to `Err(ClockError)` (`ClockDisposition::PreEffectFailure`, opaque `ClockSubstituteError::InjectedFaultTriggered { fault, operation }`).
//! - `BRANCH-SUBSTITUTE-WAIT-CORRUPTED-READING-REFUSED`: Condition: future is polled, `accept_clock_forms` and `request_product.decode_receipt` succeed, and active fault resolution selects `ClockSubstituteFault::ReadingCorrupted`.
//!   Decision: exercises post-sample [`crate::declaration`] validation by attempting `ClockTimestampProduct::encode` over a `RetryWindowCompleted` view with `completed_monotonic_millis: current_monotonic_millis` below `current_monotonic_millis + computed_wait_millis`, increments `invocation_count` via `u64::saturating_add(1)`, and leaves stored clocks unchanged.
//!   Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `std::collections::VecDeque::pop_front`, `u64::saturating_add`, `ClockTimestampProduct::encode`, `ClockSubstituteFault::disposition`, `ClockErrorCause::from_member_error`, and `ClockError::new`.
//!   Outcome: resolves to `Err(ClockError)` (`ClockDisposition::ValueRefusal`, opaque `ClockSubstituteError::TimestampEncodingRejected { source }`).
//! - `BRANCH-SUBSTITUTE-WAIT-STEP-OVERFLOW-REFUSED`: Condition: future is polled, `accept_clock_forms` and `request_product.decode_receipt` succeed, no fault is active, and checked `computed_wait_millis`, coupled wall-clock, or `auto_step_millis` addition overflows `u64` or exceeds `MAX_REPRESENTABLE_CLOCK_MILLIS`.
//!   Decision: refuses clock wrap-around fail-closed before mutating `current_wall_unix_millis`, `current_monotonic_millis`, or `accumulated_retry_wait_millis`, incrementing `invocation_count` via `u64::saturating_add(1)`.
//!   Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `u64::checked_add`, `u64::saturating_add`, `ClockErrorCause::from_member_error`, and `ClockError::new`.
//!   Outcome: resolves to `Err(ClockError)` (`ClockDisposition::ValueRefusal`, opaque `ClockSubstituteError::ClockStepOverflow { base_millis, delta_millis, max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS }`).
//! - `BRANCH-SUBSTITUTE-WAIT-RETRY-BACKOFF-COMPLETED`: Condition: future is polled, `accept_clock_forms` and `request_product.decode_receipt` succeed with `ClockRequestForm::RetryBackoffWait(bounds)` and `ClockRequestView::RetryBackoffWait { computed_wait_millis, .. }`, no fault is active, and all checked additions stay within `MAX_REPRESENTABLE_CLOCK_MILLIS`.
//!   Decision: advances simulated monotonic and optional coupled wall-clock time without sleeping OS threads, encodes `ClockTimestampView::RetryWindowCompleted { started_monotonic_millis, completed_monotonic_millis, waited_millis: computed_wait_millis }` under `ClockTimestampForm::RetryWindowCompleted(bounds)`, updates `accumulated_retry_wait_millis` via `u64::saturating_add(computed_wait_millis)` and `invocation_count` via `u64::saturating_add(1)`, and drops the guard before resolving.
//!   Dependency: `std::sync::Mutex::lock`, `std::sync::PoisonError::into_inner`, `u64::checked_add`, `u64::saturating_add`, and `ClockTimestampProduct::encode`.
//!   Outcome: resolves to `Ok(ClockTimestampProduct)` carrying `ClockTimestampForm::RetryWindowCompleted(bounds)`.
//!
//! Branches (`ClockPortContractDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-PORT-CONTRACT-DEPS-DEBUG`: Condition: `ClockPortContractDeps` formatted via `std::fmt::Debug`.
//!   Decision: formats secret-free diagnostics-only struct output exposing `self.call_deps` and `has_pre_effect_fault_port: self.pre_effect_fault_port.is_some()` while eliding the opaque `Option<ClockPortHandle>` trait object via `DebugStruct::finish_non_exhaustive`.
//!   Dependency: `Option::is_some`, `std::fmt::Formatter::debug_struct`, `std::fmt::DebugStruct::field`, and `std::fmt::DebugStruct::finish_non_exhaustive`. Outcome: writes the diagnostic struct summary and returns `std::fmt::Result`.
//!
//! Branches (`ClockPortContractViolation::fmt` for `std::fmt::Display`):
//! - `BRANCH-PORT-CONTRACT-VIOLATION-DISPLAY`: Condition: any `ClockPortContractViolation` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats secret-free diagnostics-only failure context rendering closed identifiers exclusively via `ClockIdentifier::name`, `ClockOperationKind::name`, `ClockDisposition::name`, and `ClockFreshnessVerdict::name` alongside numeric bounds or underlying `Display` messages (never `Debug` text).
//!   Dependency: `ClockIdentifier::name`, `ClockRequestForm::operation_kind`, `ClockOperationKind::name`, `ClockDisposition::name`, `ClockFreshnessVerdict::name`, `IdempotencyPrimitiveError::fmt`, `ClockError::fmt`, `ClockDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`. Outcome: writes the diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`ClockPortContractViolation::source` for `std::error::Error`):
//! - `BRANCH-PORT-CONTRACT-VIOLATION-SOURCE-UNDERLYING`: Condition: `self` matches `IdempotencyPrimitives { source }`, `PositiveInvocationFailed { error, .. }`, or `ClockDeclaration { source }`. Decision: exposes the underlying `IdempotencyPrimitiveError`, `ClockError`, or `ClockDeclarationError` reference for standard error-chain traversal. Dependency: none. Outcome: returns `Some(source)` or `Some(error)` as `Option<&(dyn std::error::Error + 'static)>`.
//! - `BRANCH-PORT-CONTRACT-VIOLATION-SOURCE-NONE`: Condition: `self` matches `UnwiredTargetIdentifier { .. }`, `MissingRequiredFaultProbe`, `ReceiptRefusalViolated { .. }`, `MalformedInputMisclassified { .. }`, `MonotonicRegressionObserved { .. }`, `FreshnessTransitionViolated { .. }`, `RetryWaitAccountingViolated { .. }`, or `OuterEdgeFaultMisclassified { .. }`. Decision: reports no nested error cause on contract-assertion variants. Dependency: none. Outcome: returns `None`.
//!
//! Branches (`run_clock_port_contract`):
//! - `BRANCH-PORT-CONTRACT-UNWIRED-TARGET`: Condition: `deps.call_deps.members.get(&params.identifier)` returns `None`.
//!   Decision: refuses port-contract execution when the target `ClockIdentifier` is absent from `deps.call_deps.members`.
//!   Dependency: `std::collections::BTreeMap::get`. Outcome: returns `ClockPortContractFuture` resolving to `Err(ClockPortContractViolation::UnwiredTargetIdentifier { identifier: params.identifier })`.
//! - `BRANCH-PORT-CONTRACT-MISSING-FAULT-PROBE`: Condition: `deps.call_deps.members.get(&params.identifier)` returns `Some(_)`, `params.fault_probe_mode == ClockFaultProbeMode::Mandatory`, and `deps.pre_effect_fault_port.is_none()`.
//!   Decision: refuses vacuous omission of outer-edge `PreEffectFailure` verification when `ClockFaultProbeMode::Mandatory` is selected.
//!   Dependency: `std::collections::BTreeMap::get` and `Option::is_none`. Outcome: returns `ClockPortContractFuture` resolving to `Err(ClockPortContractViolation::MissingRequiredFaultProbe)`.
//! - `BRANCH-PORT-CONTRACT-KEY-DERIVATION-FAILED`: Condition: target member and fault-probe presence pass, and `payload.base_idempotency_key.derive_child` with `IdempotencyScopeKind::InnerFamilyCall` and `issued_at_unix_millis: payload.sample_key_issued_at_unix_millis` returns `Err(source)`.
//!   Decision: surfaces child `StageIdempotencyKey` validation failure intact without `unwrap` or `expect`.
//!   Dependency: `StageIdempotencyKey::derive_child`. Outcome: returns `ClockPortContractFuture` resolving to `Err(ClockPortContractViolation::IdempotencyPrimitives { source })`.
//! - `BRANCH-PORT-CONTRACT-POSITIVE-INVOCATION-FAILED@v2`: Condition: any valid generated (`generate_valid_clock_request_products`) or state-transition `ClockRequestProduct` for a form in `wired_member.declaration.accepted_request_forms()` returns `Err(error)` from `read_clock`/direct `IClockPort::read` (for `is_read()` forms) or `wait_clock_retry`/direct `IClockPort::wait_retry` (for `RetryBackoffWait`).
//!   Decision: fails the port contract and carries the triggering `ClockError` unchanged alongside the `ClockRequestForm` that failed.
//!   Dependency: `generate_valid_clock_request_products`, `read_clock`, `wait_clock_retry`, `IClockPort::read`, and `IClockPort::wait_retry`. Outcome: returns `ClockPortContractFuture` resolving to `Err(ClockPortContractViolation::PositiveInvocationFailed { form, error })`.
//! - `BRANCH-PORT-CONTRACT-RECEIPT-DECODE-FAILED`: Condition: any `Ok(timestamp_product)` emitted for an accepted `ClockRequestForm` fails `timestamp_product.decode_receipt(accepted_form.expected_output_form())` with `Err(source)`.
//!   Decision: rejects non-conforming canonical output encoding on `CLOCK_TIMESTAMP_OUTPUT_SLOT`.
//!   Dependency: `ClockRequestForm::expected_output_form` and `ClockTimestampProduct::decode_receipt`. Outcome: returns `ClockPortContractFuture` resolving to `Err(ClockPortContractViolation::ClockDeclaration { source })`.
//! - `BRANCH-PORT-CONTRACT-RECEIPT-REFUSAL-VIOLATED@v2`: Condition: for any descriptor or authority refusal probe (stage-scope operation denial, widened `ClockAuthorityScope`, undeclared `ClockRequestForm` bound profile, or input-product `ClockRequestForm` diverging from `plan_params.requested_form`), `accept_clock_forms` fails to return `Err(refusal)` with `refusal.refused_slot() == CLOCK_REQUEST_INPUT_SLOT`, or across `read_clock`/`wait_clock_retry` and direct `IClockPort::read`/`IClockPort::wait_retry` any of those probes, cross-method dispatch (`RetryBackoffWait` to `read`, `is_read()` to `wait_retry`), or `ClockInvocationEnvelope::ResumeByKey` fails to return `Err(ClockError)` pairing `ClockDisposition::ValueRefusal` and `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }`.
//!   Decision: verifies `accept_clock_forms` refuses descriptor and authority probes on `CLOCK_REQUEST_INPUT_SLOT` and rejects call or port implementations bypassing receipt-before-decode authority, cross-method, `ResumeByKey`, or descriptor guards.
//!   Dependency: `accept_clock_forms`, `ClockCompositionRefusal::refused_slot`, `read_clock`, `wait_clock_retry`, `IClockPort::read`, `IClockPort::wait_retry`, `ClockError::disposition`, and `ClockError::refusal_detail`. Outcome: returns `ClockPortContractFuture` resolving to `Err(ClockPortContractViolation::ReceiptRefusalViolated { attempted_form })`.
//! - `BRANCH-PORT-CONTRACT-MALFORMED-INPUT-MISCLASSIFIED@v2`: Condition: over any `accepted_form` in `wired_member.declaration.accepted_request_forms()`, any corrupt `ClockRequestProduct` emitted by `generate_malformed_clock_request_products` sent through `read_clock`/direct `IClockPort::read` (for `is_read()` forms) or `wait_clock_retry`/direct `IClockPort::wait_retry` (for `RetryBackoffWait`) returns `Ok(_)` or `Err(error)` where `error.disposition() != ClockDisposition::ValueRefusal`, `error.refusal_detail().is_some()`, or `error.member_source().is_none()`.
//!   Decision: rejects port implementation failing to decode receipts via `ClockRequestProduct::decode_receipt` or misclassifying corrupt request frames.
//!   Dependency: `generate_malformed_clock_request_products`, `read_clock`, `wait_clock_retry`, `IClockPort::read`, `IClockPort::wait_retry`, `ClockError::disposition`, `ClockError::refusal_detail`, and `ClockError::member_source`. Outcome: returns `ClockPortContractFuture` resolving to `Err(ClockPortContractViolation::MalformedInputMisclassified { accepted_form, observed_disposition })`.
//! - `BRANCH-PORT-CONTRACT-MONOTONIC-REGRESSION@v2`: Condition: sequential `ClockRequestForm::MonotonicSample` invocations via `read_clock` (or pre-wait and post-wait `MonotonicSample` readings bracketing `RetryBackoffWait` via `wait_clock_retry` when both forms are declared) yield `observed_millis < previous_millis`.
//!   Decision: rejects backward monotonic tick regression across calls.
//!   Dependency: `read_clock`, `wait_clock_retry`, and `ClockTimestampProduct::decode_receipt`. Outcome: returns `ClockPortContractFuture` resolving to `Err(ClockPortContractViolation::MonotonicRegressionObserved { previous_millis, observed_millis })`.
//! - `BRANCH-PORT-CONTRACT-FRESHNESS-TRANSITION-VIOLATED@v2`: Condition: for a declared `ClockRequestForm::FreshnessWindowCheck(bounds)`, any `XA-06` probe (`FreshWithinWindow`, `StalePastWindow`, or `ClockRegressionDetected`) invoked via `read_clock` decodes to `ClockTimestampView::FreshnessEvaluated` whose echoed `anchor_millis`, `require_nonzero_unix_anchor`, or `evaluation.verdict` disagrees with the probe's requested anchor or `expected_verdict` from `bounds.evaluate_freshness`.
//!   Decision: rejects port implementation ignoring request anchors or miscomputing `XA-06` freshness verdicts against `bounds.effective_window_millis()`.
//!   Dependency: `u64::checked_sub`, `ClockRequestProduct::encode`, `FreshnessWindowBounds::effective_window_millis`, `FreshnessWindowBounds::evaluate_freshness`, `read_clock`, and `ClockTimestampProduct::decode_receipt`. Outcome: returns `ClockPortContractFuture` resolving to `Err(ClockPortContractViolation::FreshnessTransitionViolated { bounds, expected_verdict, observed_verdict })`.
//! - `BRANCH-PORT-CONTRACT-RETRY-WAIT-VIOLATED@v2`: Condition: for a declared `ClockRequestForm::RetryBackoffWait(bounds)`, a valid retry probe invoked via `wait_clock_retry` decodes to `ClockTimestampView::RetryWindowCompleted` with `waited_millis != expected_wait_millis`.
//!   Decision: rejects port implementation failing to honor the requested `XA-10` backoff wait duration.
//!   Dependency: `RetryBackoffBounds::compute_backoff_delay`, `ClockRequestProduct::encode`, `wait_clock_retry`, and `ClockTimestampProduct::decode_receipt`. Outcome: returns `ClockPortContractFuture` resolving to `Err(ClockPortContractViolation::RetryWaitAccountingViolated { bounds, expected_wait_millis, observed_wait_millis })`.
//! - `BRANCH-PORT-CONTRACT-OUTER-EDGE-FAULT-MISCLASSIFIED@v3`: Condition: `deps.pre_effect_fault_port` is `Some(fault_port)` and invoking `fault_port.read` (for `is_read()` forms — testing out-of-range/pre-epoch fault and never expecting `CallDeadlineExceeded` or `TimerUnavailable` on reads) or `fault_port.wait_retry` (for `RetryBackoffWait` — testing deadline-elapsed fault on waits) with a valid `Fresh` request returns `Ok(_)` or `Err(error)` where `error.disposition() != ClockDisposition::PreEffectFailure`, `error.refusal_detail().is_some()`, or `error.member_source().is_none()`.
//!   Decision: rejects outer-edge fault port failing to classify out-of-range/pre-epoch read faults or deadline-elapsed wait faults as `ClockDisposition::PreEffectFailure` with an opaque member error source.
//!   Dependency: `IClockPort::read`, `IClockPort::wait_retry`, `ClockError::disposition`, `ClockError::refusal_detail`, and `ClockError::member_source`. Outcome: returns `ClockPortContractFuture` resolving to `Err(ClockPortContractViolation::OuterEdgeFaultMisclassified { form: accepted_form, observed_disposition })`.
//! - `BRANCH-PORT-CONTRACT-VERIFIED@v2`: Condition: target `params.identifier` is wired, fault-probe policy is satisfied (`Some(fault_port)` verified across all declared forms or `(ClockFaultProbeMode::OmittedForLiveService, None)`), and all positive multi-sample checks, receipt-before-decode and cross-method refusals, malformed-payload `ValueRefusal` checks, monotonic non-regression transitions, `XA-06` freshness transitions, and `XA-10` retry-wait transitions succeed.
//!   Decision: accumulates `verified_form_count`, `positive_sample_count`, `refusal_check_count`, `state_transition_check_count`, and `fault_probe_check_count` via `usize::saturating_add`.
//!   Dependency: `read_clock`, `wait_clock_retry`, `IClockPort::read`, `IClockPort::wait_retry`, `accept_clock_forms`, `ClockTimestampProduct::decode_receipt`, and `usize::saturating_add`. Outcome: returns `ClockPortContractFuture` resolving to `Ok(ClockPortContractReport)` for `params.identifier`.
//!
//! Branches (canonical closed-set ordering across `ClockSubstituteFault`, `ClockSubstituteServiceState`, and `ClockFaultProbeMode`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `ClockSubstituteFault`, `ClockSubstituteServiceState`, or `ClockFaultProbeMode` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in ascending declaration order matching its `ALL` slice. Dependency: none. Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod port_contract;
mod port_contract_probes;
mod port_contract_synthesis;
mod port_contract_transitions;
mod substitute_invoke;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_invoke;
#[cfg(test)]
mod test_invoke_operations;
#[cfg(test)]
mod test_port_contract;
#[cfg(test)]
mod test_port_contract_violations;

pub use self::interface::{
    AdvanceSubstituteClockParams, ClockFaultProbeMode, ClockPortContractDeps,
    ClockPortContractFuture, ClockPortContractParams, ClockPortContractPayload,
    ClockPortContractReport, ClockPortContractReturn, ClockPortContractViolation,
    ClockPortSubstitute, ClockPortSubstituteConstructorParams, ClockPortSubstituteReturn,
    ClockSubstituteError, ClockSubstituteFault, ClockSubstituteServiceState,
    ClockSubstituteSnapshot, ClockSubstituteSnapshotReturn, DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS,
    DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS, DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
    EnqueueSubstituteFaultParams, MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS,
    RegressSubstituteWallClockParams, RunClockPortContractFn, SetSubstituteServiceStateParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdvanceSubstituteClockParamsOverrides, ClockPortContractDepsOverrides,
    ClockPortContractParamsOverrides, ClockPortContractPayloadOverrides,
    ClockPortContractReportOverrides, ClockPortSubstituteConstructorParamsOverrides,
    ClockSubstituteSnapshotOverrides, EnqueueSubstituteFaultParamsOverrides,
    RegressSubstituteWallClockParamsOverrides, SetSubstituteServiceStateParamsOverrides,
    build_advance_substitute_clock_params, build_clock_port_contract_deps,
    build_clock_port_contract_params, build_clock_port_contract_payload,
    build_clock_port_contract_report, build_clock_port_substitute,
    build_clock_port_substitute_constructor_params, build_clock_substitute_snapshot,
    build_enqueue_substitute_fault_params, build_regress_substitute_wall_clock_params,
    build_set_substitute_service_state_params, mock_run_clock_port_contract,
};
pub use self::port_contract::run_clock_port_contract;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use crate::declaration::{
    ClockDeclaration, MAX_REPRESENTABLE_CLOCK_MILLIS, MIN_WALL_CLOCK_UNIX_MILLIS,
};
use crate::error::ClockDisposition;

use self::interface::{ClockSubstituteStateCore, SubstituteMillisReturn};

const fn snapshot_from_core(
    core: &ClockSubstituteStateCore,
    queued_fault_count: usize,
) -> ClockSubstituteSnapshot {
    ClockSubstituteSnapshot {
        service_state: core.service_state,
        current_wall_unix_millis: core.current_wall_unix_millis,
        current_monotonic_millis: core.current_monotonic_millis,
        auto_step_millis: core.auto_step_millis,
        couple_retry_wait_to_wall_clock: core.couple_retry_wait_to_wall_clock,
        queued_fault_count,
        invocation_count: core.invocation_count,
        accumulated_retry_wait_millis: core.accumulated_retry_wait_millis,
    }
}

const fn checked_clock_add(base_millis: u64, delta_millis: u64) -> SubstituteMillisReturn {
    match base_millis.checked_add(delta_millis) {
        Some(sum) if sum <= MAX_REPRESENTABLE_CLOCK_MILLIS => Ok(sum),
        Some(_) | None => Err(ClockSubstituteError::ClockStepOverflow {
            base_millis,
            delta_millis,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        }),
    }
}

impl ClockSubstituteFault {
    /// Complete ordered array of all four closed [`ClockSubstituteFault`] variants.
    pub const ALL: [Self; 4] = [
        Self::SourceUnavailable,
        Self::DeadlineElapsed,
        Self::WaitCancelled,
        Self::ReadingCorrupted,
    ];

    /// Returns the canonical snake-case diagnostic spelling for this injected fault identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SourceUnavailable => "source_unavailable",
            Self::DeadlineElapsed => "deadline_elapsed",
            Self::WaitCancelled => "wait_cancelled",
            Self::ReadingCorrupted => "reading_corrupted",
        }
    }

    /// Maps this injected fault identifier to its single-sourced [`ClockDisposition`].
    #[must_use]
    pub const fn disposition(self) -> ClockDisposition {
        match self {
            Self::SourceUnavailable | Self::DeadlineElapsed | Self::WaitCancelled => {
                ClockDisposition::PreEffectFailure
            }
            Self::ReadingCorrupted => ClockDisposition::ValueRefusal,
        }
    }
}

impl ClockSubstituteServiceState {
    /// Complete ordered array of all five closed [`ClockSubstituteServiceState`] values.
    pub const ALL: [Self; 5] = [
        Self::Operational,
        Self::FaultLatch(ClockSubstituteFault::SourceUnavailable),
        Self::FaultLatch(ClockSubstituteFault::DeadlineElapsed),
        Self::FaultLatch(ClockSubstituteFault::WaitCancelled),
        Self::FaultLatch(ClockSubstituteFault::ReadingCorrupted),
    ];

    /// Returns `"operational"` for [`Self::Operational`] and delegates [`Self::FaultLatch`] to [`ClockSubstituteFault::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Operational => "operational",
            Self::FaultLatch(fault) => fault.name(),
        }
    }
}

impl ClockFaultProbeMode {
    /// Complete ordered array of both closed [`ClockFaultProbeMode`] variants.
    pub const ALL: [Self; 2] = [Self::Mandatory, Self::OmittedForLiveService];

    /// Returns the canonical snake-case diagnostic spelling for this fault-probe mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Mandatory => "mandatory",
            Self::OmittedForLiveService => "omitted_for_live_service",
        }
    }
}

impl ClockPortSubstitute {
    /// Validates initial clock bounds and FIFO fault-queue capacity and constructs a stateful [`ClockPortSubstitute`].
    pub fn try_new(params: ClockPortSubstituteConstructorParams) -> ClockPortSubstituteReturn {
        if params.initial_wall_unix_millis < MIN_WALL_CLOCK_UNIX_MILLIS {
            return Err(ClockSubstituteError::ZeroInitialWallClock);
        }
        for candidate in [
            params.initial_wall_unix_millis,
            params.initial_monotonic_millis,
            params.auto_step_millis,
        ] {
            if candidate > MAX_REPRESENTABLE_CLOCK_MILLIS {
                return Err(ClockSubstituteError::TimestampOutOfBounds {
                    actual_millis: candidate,
                    max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                });
            }
        }
        if params.queued_faults.len() > MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS {
            return Err(ClockSubstituteError::FaultQueueOverflow {
                actual_count: params.queued_faults.len(),
                max_count: MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS,
            });
        }
        Ok(Self {
            declaration: params.declaration,
            state: Arc::new(Mutex::new(ClockSubstituteStateCore {
                service_state: params.initial_service_state,
                current_wall_unix_millis: params.initial_wall_unix_millis,
                current_monotonic_millis: params.initial_monotonic_millis,
                auto_step_millis: params.auto_step_millis,
                couple_retry_wait_to_wall_clock: params.couple_retry_wait_to_wall_clock,
                queued_faults: VecDeque::from(params.queued_faults),
                invocation_count: 0_u64,
                accumulated_retry_wait_millis: 0_u64,
            })),
        })
    }

    /// Borrows the immutable holder-scoped [`ClockDeclaration`] without locking mutable clock state.
    #[must_use]
    pub const fn declaration(&self) -> &ClockDeclaration {
        &self.declaration
    }

    /// Copies a point-in-time [`ClockSubstituteSnapshot`] synchronously under the single private state lock.
    #[must_use]
    pub fn snapshot(&self) -> ClockSubstituteSnapshot {
        let core = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        snapshot_from_core(&core, core.queued_faults.len())
    }

    /// Atomically advances wall-clock and monotonic readings using checked addition bounded to [`MAX_REPRESENTABLE_CLOCK_MILLIS`].
    pub fn advance_clock(
        &self,
        params: AdvanceSubstituteClockParams,
    ) -> ClockSubstituteSnapshotReturn {
        let mut core = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let next_wall = checked_clock_add(core.current_wall_unix_millis, params.wall_delta_millis)?;
        let next_monotonic =
            checked_clock_add(core.current_monotonic_millis, params.monotonic_delta_millis)?;
        core.current_wall_unix_millis = next_wall;
        core.current_monotonic_millis = next_monotonic;
        Ok(snapshot_from_core(&core, core.queued_faults.len()))
    }

    /// Steps `current_wall_unix_millis` strictly backward to simulate `XA-06` calendar skew while preserving monotonic ticks.
    pub fn regress_wall_clock(
        &self,
        params: RegressSubstituteWallClockParams,
    ) -> ClockSubstituteSnapshotReturn {
        if params.backward_delta_millis == 0_u64 {
            return Err(ClockSubstituteError::ZeroWallRegressionDelta);
        }
        let mut core = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let regressed_wall = match core
            .current_wall_unix_millis
            .checked_sub(params.backward_delta_millis)
        {
            Some(candidate) if candidate >= MIN_WALL_CLOCK_UNIX_MILLIS => candidate,
            Some(_) | None => {
                return Err(ClockSubstituteError::WallRegressionBelowFloor {
                    current_wall_unix_millis: core.current_wall_unix_millis,
                    backward_delta_millis: params.backward_delta_millis,
                    min_wall_unix_millis: MIN_WALL_CLOCK_UNIX_MILLIS,
                });
            }
        };
        core.current_wall_unix_millis = regressed_wall;
        Ok(snapshot_from_core(&core, core.queued_faults.len()))
    }

    /// Replaces `service_state` under the single private lock without mutating clocks or `queued_faults`.
    pub fn set_service_state(
        &self,
        params: SetSubstituteServiceStateParams,
    ) -> ClockSubstituteSnapshot {
        let mut core = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        core.service_state = params.service_state;
        snapshot_from_core(&core, core.queued_faults.len())
    }

    /// Appends one-shot `params.fault` onto the back of the FIFO fault queue up to [`MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS`].
    pub fn enqueue_fault(
        &self,
        params: EnqueueSubstituteFaultParams,
    ) -> ClockSubstituteSnapshotReturn {
        let mut core = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let current_len = core.queued_faults.len();
        if current_len >= MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS {
            return Err(ClockSubstituteError::FaultQueueOverflow {
                actual_count: current_len.saturating_add(1_usize),
                max_count: MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS,
            });
        }
        core.queued_faults.push_back(params.fault);
        Ok(snapshot_from_core(&core, core.queued_faults.len()))
    }
}
