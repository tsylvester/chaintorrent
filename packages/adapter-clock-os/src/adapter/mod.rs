//! Split `IClockPort` operating-system adapter providing direct synchronous no-deadline OS wall-clock, monotonic, and freshness reads plus a separate `Send`-future deadlined cancel-safe retry-wait method with contract runners over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], and [`clock_port::call`].
//!
//! This process-boundary adapter folder depends exclusively on [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], private `tokio::time` non-blocking timers, and the workspace's `tracing` instrumentation facade (plus `clock_port::port_substitute` behind `test-support` and `test`, and `telemetry_capture::capture` behind `#[cfg(test)]`), with zero sibling concrete or adapter dependencies, zero OS or runtime types leaked onto the public surface, zero `unsafe`, zero numeric `as` conversions, zero telemetry durations or duration timers (the collector timestamps spans and events), zero blocking calls inside `ClockCallFuture`, zero lock guards or borrowed cells held across `.await` points, and zero `Arc` or `Rc`:
//! - Instrumentation span constant and structured events:
//!   - `OS_CLOCK_ADAPTER_SPAN_NAME` (`"adapter_clock_os.invoke"`): names the `tracing::info_span!` entered synchronously via `span.in_scope` on every `<OsClockAdapter as IClockPort>::read` call and attached via `tracing::Instrument::instrument` (holding zero span guard across `.await`) on every `<OsClockAdapter as IClockPort>::wait_retry` future, carrying secret-free `(run_key, stage_id, member_id)` derived from `StageIdempotencyKey` (`scope_kind().name()`, lowercase hex `correlation_id()`, `issued_at_unix_millis()`, and lowercase hex `stage_identity_digest()`) and `OS_CLOCK_IDENTIFIER.name()` (`"os_clock"`).
//!   - Every outcome emits a structured `tracing` event inside that span (`tracing::info!` on `Ok`, `tracing::warn!` on `Err`) carrying canonical `request_form_operation` and `output_form_operation` spellings via `ClockOperationKind::name`, and on `Err` `ClockDisposition::name`, `cause_kind` (`ClockRefusalKind::name` or `"member_source"`), `failure_kind` (`OsClockFailureKind::name` or `"none"`), `syscall_diagnostic_kind` (`"system_time_underflow"` or `"none"`), `system_time_underflow_millis` (recorded only with `"system_time_underflow"`), and `refusal_slot` (`ClockProductSlot::name` or `"none"`). Zero code measures, stores, or reports a duration; the collector timestamps the start of every span and event.
//!   - Every elapsed retry-wait call deadline in `wait_retry` emits a structured `tracing::warn!` event inside the span naming `OsClockSettingKey::CallDeadlineMillis.name()` (`"call_deadline_millis"`), `deadline_millis`, `operation`, and `ClockDisposition::PreEffectFailure.name()`, and every completed `XA-10` `RetryBackoffWait` emits a structured `tracing::info!` event naming `OsClockSettingKey::CallDeadlineMillis.name()`, `attempt_index`, `waited_millis`, `max_ceiling_millis`, and whether `waited_millis == bounds.max_ceiling_millis()` so shipped operational defaults remain tunable from observed operation.
//!   - Instrumentation assertions in `#[cfg(test)]` tests capture and verify all spans, outcome events, and setting-named events exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`, zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache` calls).
//! - Public adapter constructor parameters, return alias, and `IClockPort` adapter struct (one adapter struct in this folder, omitting `Default` on every production struct and exporting zero standalone functions beside the adapter):
//!   - `OsClockAdapterConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `pub settings: OsClockSettings` from [`crate::settings`] and `pub declaration: OsClockDeclaration` from [`crate::declaration`].
//!     Rationale: `OS_CLOCK_HAS_INNER_FAMILY_SELECTIONS` in [`crate::declaration`] is `false`, so post-fold adapter construction receives only the holder's admitted operational `OsClockSettings` (carrying `authority_scope()` and `call_deadline_millis()` for `wait_retry`) and static `OsClockDeclaration` (carrying `ClockDeclaration`, `ClockIdentifier::OsClock`, `granted_authority_scope()`, and `accepted_request_forms()`) with zero unused collaborator handles and zero OS or runtime types.
//!   - `OsClockAdapterReturn` (`Result<OsClockAdapter, OsClockDeclarationError>`), refusing mismatched holder scopes before runtime execution with `OsClockDeclarationError::AuthorityScopeWideningRefused` from [`crate::declaration`] rather than inventing a redundant error type.
//!   - `OsClockAdapter` (`Send + Sync + 'static`, omitting `Default` and `Clone`, implementing secret-free `std::fmt::Debug` exposing `settings` and `declaration` via `DebugStruct::finish_non_exhaustive` while keeping private monotonic origin and OS time backend confined, and implementing `IClockPort` from [`clock_port::port`]):
//!     - Constructed exclusively via `OsClockAdapter::try_new(params: OsClockAdapterConstructorParams) -> OsClockAdapterReturn`, validating `params.settings.authority_scope().permits_scope(params.declaration.granted_authority_scope())` and capturing `tokio::time::Instant::now()` as its private monotonic origin (which falls back safely to `std::time::Instant::now()` outside an active Tokio runtime without panicking).
//!     - Exposes `settings(&self) -> OsClockSettings`, `declaration(&self) -> &OsClockDeclaration`, and `clock_declaration(&self) -> &ClockDeclaration` for composition-root `WiredClockMember` wiring and inspection.
//!     - Implements `<OsClockAdapter as IClockPort>::read(&self, params: ClockPortParams, payload: ClockPortPayload) -> ClockPortReturn` synchronously inside `span.in_scope` with no future, no deadline, and no `CallDeadlineExceeded`:
//!       - Refuses `ClockInvocationEnvelope::ResumeByKey` (because `OS_CLOCK_PERFORMS_IRREVERSIBLE_EFFECT` is `false` with zero durable store custody) and any non-read form (`!params.plan_params.requested_form.is_read()`, i.e., `ClockRequestForm::RetryBackoffWait`) fail-closed on receipt ahead of `accept_clock_forms`, `ClockRequestProduct::decode_receipt`, and any OS clock call, returning `Err(ClockError)` pairing `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//!       - Enforces pre-decode receipt acceptance on `ClockInvocationEnvelope::Fresh(request_product)` via `accept_clock_forms` from [`clock_port::acceptance`] ahead of `ClockRequestProduct::decode_receipt`, mapping any `ClockCompositionRefusal` to `ValueRefusal` + `ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }` without calling OS clocks.
//!       - Decodes `request_product` exclusively via `ClockRequestProduct::decode_receipt(accepted_forms.accepted_request_form)`, mapping any `ClockDeclarationError` unchanged into `OsClockError::from(source).into_clock_error()` (`ClockDisposition::ValueRefusal`, opaque `OsClockError` recoverable by reference via `ClockError::downcast_member_source::<OsClockError>()`).
//!       - Samples OS wall-clock readings via `std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)` (validating `OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS..=OS_CLOCK_MAX_REPRESENTABLE_MILLIS` with `u64::try_from`, confining pre-epoch `SystemTimeError` via `OsClockError::from_system_time_error`) and OS monotonic ticks via `tokio::time::Instant::now().checked_duration_since(self.monotonic_origin)` (validating `0..=OS_CLOCK_MAX_REPRESENTABLE_MILLIS` with `u64::try_from`, mapping monotonic `None` or overflow to `OsClockErrorDetail::ReadingOutOfRange`).
//!       - Evaluates `XA-06` `FreshnessWindowCheck(bounds)` by sampling both wall-clock and monotonic readings, selecting `evaluated_unix_millis` when `require_nonzero_unix_anchor` is `true` and `evaluated_monotonic_millis` when `false`, delegating classification to `FreshnessWindowBounds::evaluate_freshness` (`FreshWithinWindow`, `StalePastWindow`, `ClockRegressionDetected`), and encoding `ClockTimestampView::FreshnessEvaluated` under `ClockEncodingVersion::V1`.
//!       - Encodes every output exclusively via `ClockTimestampProduct::encode` under `accepted_forms.emitted_timestamp_form` and `ClockEncodingVersion::V1`, confining OS read faults inside `OsClockError` (`WallClockBeforeUnixEpoch`, `ReadingOutOfRange`, classified `ClockDisposition::PreEffectFailure`) and never emitting `CallDeadlineExceeded`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`.
//!     - Implements `<OsClockAdapter as IClockPort>::wait_retry<'a>(&'a self, params: ClockPortParams, payload: ClockPortPayload) -> ClockCallFuture<'a>` returning a cancel-safe `ClockCallFuture<'a>` instrumented via `tracing::Instrument::instrument(span)` with zero pre-poll timer or state mutation:
//!       - Defers all receipt checks, decoding, deadline checks, monotonic sampling, and sleep registration inside `Box::pin(async move { ... }.instrument(span))` so dropping an unpolled or pending `ClockCallFuture` deregisters the Tokio timer cleanly with zero pre-poll mutation, zero leaked tasks, zero side effects, and zero store custody.
//!       - Refuses `ClockInvocationEnvelope::ResumeByKey` and any read form (`params.plan_params.requested_form.is_read()`, i.e., `WallClockSample`, `MonotonicSample`, or `FreshnessWindowCheck`) fail-closed on receipt ahead of `accept_clock_forms`, `ClockRequestProduct::decode_receipt`, and any timer call, returning `Err(ClockError)` pairing `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//!       - Enforces pre-decode receipt acceptance on `ClockInvocationEnvelope::Fresh(request_product)` via `accept_clock_forms` and decodes via `ClockRequestProduct::decode_receipt`, surfacing `ClockDeclarationError` unchanged through `OsClockError::from(source).into_clock_error()`.
//!       - Executes cancel-safe non-blocking `XA-10` `RetryBackoffWait(bounds)` under `self.settings.call_deadline_millis()`: refuses `computed_wait_millis > deadline_millis` (or an elapsed retry-wait deadline) fail-closed with `CallDeadlineExceeded` (`ClockDisposition::PreEffectFailure`), checks `started_monotonic_millis.checked_add(computed_wait_millis)` and `Instant::checked_add` against `OS_CLOCK_MAX_REPRESENTABLE_MILLIS` (mapping overflow or monotonic `checked_duration_since` returning `None` to `ReadingOutOfRange`), awaits `tokio::time::sleep_until` until `max(wait_start + computed_wait_millis, monotonic_origin + (started_monotonic_millis + computed_wait_millis))` so millisecond truncation and timer-wheel rounding never under-sleep or trigger `MonotonicCompletionRegression`, and encodes `ClockTimestampView::RetryWindowCompleted` via `ClockTimestampProduct::encode` under `ClockEncodingVersion::V1`.
//!         Rationale: computing `target_instant` as the maximum of `wait_start + computed_wait_millis` and `monotonic_origin + (started_monotonic_millis + computed_wait_millis)` guarantees both full elapsed wait duration and integer `completed_monotonic_millis >= started_monotonic_millis + computed_wait_millis` across host OS timer granularities while advancing instantaneously to the exact target under Tokio's paused virtual clock in deterministic tests.
//!     - Confines deterministic fault-injection testing to a private `#[cfg(test)]`-only internal clock backend inside this module (zero public test-double variants, zero runtime overhead in non-test builds) so package checks exercise `WallClockBeforeUnixEpoch`, `ReadingOutOfRange`, `wait_retry` `CallDeadlineExceeded`, post-sample `ClockDeclaration` refusal, and `run_clock_port_contract`'s `ClockFaultProbeMode::Mandatory` outer-edge `PreEffectFailure` probe through genuine `OsClockAdapter` instances with zero real-time waits.
//! - `#[cfg(any(test, feature = "test-support"))]` builders and contract verification:
//!   - `OsClockAdapterConstructorParamsOverrides` (`Default`, `Debug`, holding `pub settings: Option<OsClockSettings>` and `pub declaration: Option<OsClockDeclaration>`), `build_os_clock_adapter_constructor_params(overrides: OsClockAdapterConstructorParamsOverrides) -> OsClockAdapterConstructorParams` (composing `build_os_clock_settings(Default::default())` from [`crate::settings`] and `build_os_clock_declaration(Default::default())` from [`crate::declaration`] so default settings and declaration share an admitting `ClockAuthorityScope`), and `build_os_clock_adapter(overrides: OsClockAdapterConstructorParamsOverrides) -> OsClockAdapter` constructing a real `OsClockAdapter` via `OsClockAdapter::try_new`.
//!   - In-folder `#[cfg(test)]` verification runs `read_clock`, `wait_clock_retry`, `run_clock_producer_contract`, and `run_clock_consumer_contract` from [`clock_port::call`] plus deterministic `run_clock_port_contract` (`ClockFaultProbeMode::Mandatory`) from `clock_port::port_substitute` over real `OsClockAdapter` instances under Tokio's paused virtual clock (`tokio::time` `test-util`, zero real-time waits), alongside an `#[ignore]` out-of-band live host-OS `run_clock_port_contract` (`ClockFaultProbeMode::OmittedForLiveService`, `pre_effect_fault_port: None`) test against live OS wall-clock and real-time timers.
//!
//! Dependencies:
//! - [`crate::settings`]
//! - [`crate::declaration`]
//! - [`crate::error`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`clock_port::declaration`]
//! - [`clock_port::error`]
//! - [`clock_port::port`]
//! - [`clock_port::acceptance`]
//! - [`clock_port::call`]
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "- [`clock_port::port_substitute`]"
)]
#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]
//!
//! Requirements:
//! - `XA-06@v3`
//! - `XA-10@v3`
//!
//! Branches (`OsClockAdapter::try_new`):
//! - `BRANCH-OS-CLOCK-ADAPTER-TRY-NEW-AUTHORITY-WIDENING-REFUSED`: Condition: `!params.settings.authority_scope().permits_scope(params.declaration.granted_authority_scope())`.
//!   Decision: refuses mismatched settings and declaration handles whose declaration scope exceeds `params.settings.authority_scope()` fail-closed ahead of capturing a monotonic clock origin.
//!   Dependency: `OsClockSettings::authority_scope`, `OsClockDeclaration::granted_authority_scope`, and `ClockAuthorityScope::permits_scope`.
//!   Outcome: returns `Err(OsClockDeclarationError::AuthorityScopeWideningRefused { current_scope: params.settings.authority_scope(), requested_scope: params.declaration.granted_authority_scope() })`.
//! - `BRANCH-OS-CLOCK-ADAPTER-TRY-NEW-VALID`: Condition: `params.settings.authority_scope().permits_scope(params.declaration.granted_authority_scope())` holds.
//!   Decision: captures private `monotonic_origin = tokio::time::Instant::now()` without panicking inside or outside an active Tokio runtime and seals `params.settings`, `params.declaration`, and the private live OS time backend inside `OsClockAdapter`.
//!   Dependency: `OsClockSettings::authority_scope`, `OsClockDeclaration::granted_authority_scope`, `ClockAuthorityScope::permits_scope`, and `tokio::time::Instant::now`.
//!   Outcome: returns `Ok(OsClockAdapter)` (`Send + Sync + 'static`, exposing zero OS or runtime types publicly).
//!
//! Branches (`OsClockAdapter::settings`):
//! - `BRANCH-OS-CLOCK-ADAPTER-INSPECT-SETTINGS`: Condition: `OsClockAdapter` borrowed by shared reference.
//!   Decision: reads private `settings` by copy. Dependency: none.
//!   Outcome: returns `OsClockSettings`.
//!
//! Branches (`OsClockAdapter::declaration`):
//! - `BRANCH-OS-CLOCK-ADAPTER-INSPECT-DECLARATION`: Condition: `OsClockAdapter` borrowed by shared reference.
//!   Decision: borrows private `declaration` in place. Dependency: none.
//!   Outcome: returns `&OsClockDeclaration`.
//!
//! Branches (`OsClockAdapter::clock_declaration`):
//! - `BRANCH-OS-CLOCK-ADAPTER-INSPECT-CLOCK-DECLARATION`: Condition: `OsClockAdapter` borrowed by shared reference.
//!   Decision: delegates to `self.declaration.clock_declaration()` for composition-root `WiredClockMember` wiring and fold inspection. Dependency: `OsClockDeclaration::clock_declaration`.
//!   Outcome: returns `&ClockDeclaration`.
//!
//! Branches (`OsClockAdapter::fmt` for `std::fmt::Debug`):
//! - `BRANCH-OS-CLOCK-ADAPTER-DEBUG`: Condition: `OsClockAdapter` formatted via `std::fmt::Debug`.
//!   Decision: formats secret-free diagnostics-only struct output exposing `self.settings` and `self.declaration` while eliding private OS clock origin and runtime backend via `DebugStruct::finish_non_exhaustive` (never admitted, compared, keyed, or persisted at boundaries).
//!   Dependency: `std::fmt::Formatter::debug_struct`, `std::fmt::DebugStruct::field`, and `std::fmt::DebugStruct::finish_non_exhaustive`.
//!   Outcome: writes the confined debug summary and returns `std::fmt::Result`.
//!
//! Branches (`<OsClockAdapter as IClockPort>::read`):
//! - `BRANCH-OS-CLOCK-READ-RESUME-BY-KEY-REFUSED`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::ResumeByKey` (with `OS_CLOCK_PERFORMS_IRREVERSIBLE_EFFECT` equal to `false`).
//!   Decision: exhaustive `match` on `payload.envelope` refuses key-only store-custody resume on non-irreversible `adapter-clock-os` fail-closed on receipt ahead of `accept_clock_forms`, `ClockRequestProduct::decode_receipt`, and any OS clock call inside `span.in_scope`.
//!   Dependency: `ClockError::new`, `tracing::info_span!`, `tracing::Span::in_scope`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event (with zero duration fields) inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and synchronously returns `Err(ClockError)` pairing `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-OS-CLOCK-READ-WAIT-FORM-REFUSED`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::Fresh(_)` and `!params.plan_params.requested_form.is_read()` (`ClockRequestForm::RetryBackoffWait`).
//!   Decision: refuses deadlined retry-wait forms on direct synchronous `IClockPort::read` fail-closed on receipt ahead of `accept_clock_forms`, `ClockRequestProduct::decode_receipt`, and any OS clock call inside `span.in_scope`.
//!   Dependency: `ClockRequestForm::is_read`, `ClockError::new`, `tracing::info_span!`, `tracing::Span::in_scope`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside `OS_CLOCK_ADAPTER_SPAN_NAME` and synchronously returns `Err(ClockError)` pairing `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-OS-CLOCK-READ-RECEIPT-FORM-REFUSED`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::Fresh(request_product)`, `params.plan_params.requested_form.is_read()` holds, and `accept_clock_forms` returns `Err(composition_refusal)` (covering `StageScopeDeniesOperation`, `InsufficientGrantedAuthority`, `RequestedFormNotDeclared`, `UnacceptedSlotDescriptor`, or `InputDivergesFromStagePlan`).
//!   Decision: refuses authority-scope denial or widening, undeclared request form or bound profile, or stage-plan versus input-product form divergence fail-closed on receipt ahead of `ClockRequestProduct::decode_receipt` and any OS clock call inside `span.in_scope`.
//!   Dependency: `OsClockDeclaration::clock_declaration`, `ClockRequestForm::is_read`, `ClockRequestProduct::form`, `accept_clock_forms`, `ClockError::new`, `tracing::info_span!`, `tracing::Span::in_scope`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside `OS_CLOCK_ADAPTER_SPAN_NAME` and synchronously returns `Err(ClockError)` pairing `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-OS-CLOCK-READ-DECODE-VALUE-REFUSAL`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::Fresh(request_product)`, `params.plan_params.requested_form.is_read()` and `accept_clock_forms` succeed, and `request_product.decode_receipt(accepted_forms.accepted_request_form)` returns `Err(source)`.
//!   Decision: surfaces malformed or out-of-bounds canonical request bytes fail-closed via `OsClockError::from(source)` and `OsClockError::into_clock_error` without invoking OS clock calls inside `span.in_scope`.
//!   Dependency: `accept_clock_forms`, `ClockRequestProduct::decode_receipt`, `OsClockError::from`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Span::in_scope`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside `OS_CLOCK_ADAPTER_SPAN_NAME` and synchronously returns `Err(ClockError)` (`ClockDisposition::ValueRefusal`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::ClockDeclaration(source)`).
//! - `BRANCH-OS-CLOCK-READ-WALL-CLOCK-SAMPLE`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed with `ClockRequestView::WallClockSample`, OS wall-clock sampling returns `unix_millis` within `OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS..=OS_CLOCK_MAX_REPRESENTABLE_MILLIS`, and `ClockTimestampProduct::encode` admits `ClockTimestampView::WallClock { unix_millis }` under `ClockTimestampForm::WallClock` and `ClockEncodingVersion::V1`.
//!   Decision: samples synchronous no-deadline OS calendar wall-clock time via `std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)` inside `span.in_scope`, checks `u64::try_from` and range bounds with zero numeric `as` casts, and encodes `ClockTimestampProduct`.
//!   Dependency: `std::time::SystemTime::now`, `std::time::SystemTime::duration_since`, `u64::try_from`, `ClockTimestampProduct::encode`, `tracing::info_span!`, `tracing::Span::in_scope`, and `tracing::info!`.
//!   Outcome: emits a structured `tracing::info!` outcome event inside `OS_CLOCK_ADAPTER_SPAN_NAME` and synchronously returns `Ok(ClockTimestampProduct)` carrying `ClockTimestampForm::WallClock`.
//! - `BRANCH-OS-CLOCK-READ-MONOTONIC-SAMPLE`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed with `ClockRequestView::MonotonicSample`, OS monotonic elapsed sampling since `self.monotonic_origin` returns `monotonic_millis` within `0..=OS_CLOCK_MAX_REPRESENTABLE_MILLIS`, and `ClockTimestampProduct::encode` admits `ClockTimestampView::Monotonic { monotonic_millis }` under `ClockTimestampForm::Monotonic` and `ClockEncodingVersion::V1`.
//!   Decision: samples synchronous no-deadline monotonic elapsed duration via `tokio::time::Instant::now().checked_duration_since(self.monotonic_origin)` inside `span.in_scope`, checks `u64::try_from` and `OS_CLOCK_MAX_REPRESENTABLE_MILLIS` with zero numeric `as` casts, and encodes `ClockTimestampProduct`.
//!   Dependency: `tokio::time::Instant::now`, `tokio::time::Instant::checked_duration_since`, `u64::try_from`, `ClockTimestampProduct::encode`, `tracing::info_span!`, `tracing::Span::in_scope`, and `tracing::info!`.
//!   Outcome: emits a structured `tracing::info!` outcome event inside `OS_CLOCK_ADAPTER_SPAN_NAME` and synchronously returns `Ok(ClockTimestampProduct)` carrying `ClockTimestampForm::Monotonic`.
//! - `BRANCH-OS-CLOCK-READ-FRESHNESS-WINDOW-CHECK`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed with `ClockRequestForm::FreshnessWindowCheck(bounds)` and `ClockRequestView::FreshnessWindowCheck { anchor_millis, require_nonzero_unix_anchor }`, OS wall-clock and monotonic sampling both succeed within `OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS..=OS_CLOCK_MAX_REPRESENTABLE_MILLIS` and `0..=OS_CLOCK_MAX_REPRESENTABLE_MILLIS`, `bounds.evaluate_freshness` returns `Ok(evaluation)` (`FreshWithinWindow`, `StalePastWindow`, or `ClockRegressionDetected`), and `ClockTimestampProduct::encode` admits `ClockTimestampView::FreshnessEvaluated` under `ClockTimestampForm::FreshnessEvaluated(bounds)` and `ClockEncodingVersion::V1`.
//!   Decision: selects `evaluated_unix_millis` when `require_nonzero_unix_anchor` is `true` and `evaluated_monotonic_millis` when `false`, delegates `XA-06` `τ_soft`/`τ_wallet` freshness classification to `FreshnessWindowBounds::evaluate_freshness`, and encodes `ClockTimestampProduct` synchronously inside `span.in_scope`.
//!   Dependency: `std::time::SystemTime::now`, `tokio::time::Instant::now`, `tokio::time::Instant::checked_duration_since`, `FreshnessWindowBounds::evaluate_freshness`, `ClockTimestampProduct::encode`, `tracing::info_span!`, `tracing::Span::in_scope`, and `tracing::info!`.
//!   Outcome: emits a structured `tracing::info!` outcome event inside `OS_CLOCK_ADAPTER_SPAN_NAME` and synchronously returns `Ok(ClockTimestampProduct)` carrying `ClockTimestampForm::FreshnessEvaluated(bounds)`.
//! - `BRANCH-OS-CLOCK-READ-WALL-CLOCK-BEFORE-UNIX-EPOCH`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed for `WallClockSample` or `FreshnessWindowCheck`, and OS wall-clock sampling returns `Err(sys_err)` from `duration_since(std::time::UNIX_EPOCH)` or yields `unix_millis < OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS` (`1_u64`).
//!   Decision: confines `std::time::SystemTimeError` via `OsClockError::from_system_time_error` (or constructs `OsClockError::new` with `OsClockErrorDetail::WallClockBeforeUnixEpoch { operation }` when `unix_millis == 0_u64`) without leaking `SystemTimeError` publicly and maps it via `OsClockError::into_clock_error` inside `span.in_scope`.
//!   Dependency: `OsClockError::from_system_time_error`, `OsClockError::new`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Span::in_scope`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside `OS_CLOCK_ADAPTER_SPAN_NAME` and synchronously returns `Err(ClockError)` (`ClockDisposition::PreEffectFailure`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::WallClockBeforeUnixEpoch { operation }`).
//! - `BRANCH-OS-CLOCK-READ-READING-OUT-OF-RANGE`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed for `WallClockSample`, `MonotonicSample`, or `FreshnessWindowCheck`, and OS wall-clock or monotonic millisecond conversion overflows `u64::try_from`, exceeds `OS_CLOCK_MAX_REPRESENTABLE_MILLIS`, or monotonic `checked_duration_since(self.monotonic_origin)` returns `None`.
//!   Decision: refuses non-representable, overflowing, or regressed clock readings fail-closed via `OsClockError::new` with `OsClockErrorDetail::ReadingOutOfRange { domain, operation }` and maps it via `OsClockError::into_clock_error` inside `span.in_scope`.
//!   Dependency: `u64::try_from`, `tokio::time::Instant::checked_duration_since`, `OsClockError::new`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Span::in_scope`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside `OS_CLOCK_ADAPTER_SPAN_NAME` and synchronously returns `Err(ClockError)` (`ClockDisposition::PreEffectFailure`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::ReadingOutOfRange { domain, operation }`).
//!
//! Branches (`<OsClockAdapter as IClockPort>::wait_retry`):
//! - `BRANCH-OS-CLOCK-WAIT-RETRY-RESUME-BY-KEY-REFUSED`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::ResumeByKey` when the returned `ClockCallFuture` is polled (with `OS_CLOCK_PERFORMS_IRREVERSIBLE_EFFECT` equal to `false`).
//!   Decision: exhaustive `match` on `payload.envelope` inside `Box::pin(async move { ... }.instrument(span))` refuses key-only store-custody resume on non-irreversible `adapter-clock-os` fail-closed on receipt ahead of `accept_clock_forms`, `ClockRequestProduct::decode_receipt`, and any timer call (with zero pre-poll mutation if dropped unpolled).
//!   Dependency: `ClockError::new`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event (with zero duration fields) inside `OS_CLOCK_ADAPTER_SPAN_NAME` and returns `ClockCallFuture` resolving to `Err(ClockError)` pairing `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-OS-CLOCK-WAIT-RETRY-READ-FORM-REFUSED`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::Fresh(_)` and `params.plan_params.requested_form.is_read()` holds (`WallClockSample`, `MonotonicSample`, or `FreshnessWindowCheck`) when polled.
//!   Decision: refuses direct time-read forms on `IClockPort::wait_retry` fail-closed on receipt ahead of `accept_clock_forms`, `ClockRequestProduct::decode_receipt`, and any timer call inside `Box::pin(async move { ... }.instrument(span))`.
//!   Dependency: `ClockRequestForm::is_read`, `ClockError::new`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside `OS_CLOCK_ADAPTER_SPAN_NAME` and returns `ClockCallFuture` resolving to `Err(ClockError)` pairing `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-OS-CLOCK-WAIT-RETRY-RECEIPT-FORM-REFUSED`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::Fresh(request_product)`, `!params.plan_params.requested_form.is_read()` holds, and `accept_clock_forms` returns `Err(composition_refusal)` when polled.
//!   Decision: refuses authority-scope denial or widening, undeclared `RetryBackoffWait` bound profile, or stage-plan versus input-product form divergence fail-closed on receipt ahead of `ClockRequestProduct::decode_receipt` and any timer call.
//!   Dependency: `OsClockDeclaration::clock_declaration`, `ClockRequestForm::is_read`, `ClockRequestProduct::form`, `accept_clock_forms`, `ClockError::new`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside `OS_CLOCK_ADAPTER_SPAN_NAME` and returns `ClockCallFuture` resolving to `Err(ClockError)` pairing `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-OS-CLOCK-WAIT-RETRY-DECODE-VALUE-REFUSAL`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::Fresh(request_product)`, `!params.plan_params.requested_form.is_read()` and `accept_clock_forms` succeed, and `request_product.decode_receipt(accepted_forms.accepted_request_form)` returns `Err(source)`.
//!   Decision: surfaces malformed or out-of-bounds canonical retry-wait request bytes fail-closed via `OsClockError::from(source)` and `OsClockError::into_clock_error` without registering a timer.
//!   Dependency: `accept_clock_forms`, `ClockRequestProduct::decode_receipt`, `OsClockError::from`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside `OS_CLOCK_ADAPTER_SPAN_NAME` and returns `ClockCallFuture` resolving to `Err(ClockError)` (`ClockDisposition::ValueRefusal`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::ClockDeclaration(source)`).
//! - `BRANCH-OS-CLOCK-WAIT-RETRY-SUCCESS`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed with `ClockRequestForm::RetryBackoffWait(bounds)` and `ClockRequestView::RetryBackoffWait { attempt_index, computed_wait_millis, .. }`, `computed_wait_millis <= self.settings.call_deadline_millis()`, pre-wait monotonic sampling succeeds, and checked arithmetic (`started_monotonic_millis.checked_add(computed_wait_millis)` and target `tokio::time::Instant::checked_add`) stays within `OS_CLOCK_MAX_REPRESENTABLE_MILLIS`.
//!   Cancel-safe non-blocking `tokio::time::sleep_until` completes without blocking worker threads or holding any lock guard across `.await`, post-wait monotonic sampling yields `completed_monotonic_millis >= started_monotonic_millis + computed_wait_millis` within `OS_CLOCK_MAX_REPRESENTABLE_MILLIS`, and `ClockTimestampProduct::encode` admits `ClockTimestampView::RetryWindowCompleted` under `ClockTimestampForm::RetryWindowCompleted(bounds)` and `ClockEncodingVersion::V1`.
//!   Decision: awaits `tokio::time::sleep_until` to `max(wait_start + computed_wait_millis, monotonic_origin + (started_monotonic_millis + computed_wait_millis))`, emits a structured `tracing::info!` retry-wait event naming `OsClockSettingKey::CallDeadlineMillis.name()`, `attempt_index`, `waited_millis`, `max_ceiling_millis`, and whether `waited_millis == bounds.max_ceiling_millis()`, and encodes `ClockTimestampProduct`.
//!   Dependency: `OsClockSettings::call_deadline_millis`, `OsClockSettingKey::name`, `tokio::time::Instant::now`, `tokio::time::Instant::checked_duration_since`, `tokio::time::Instant::checked_add`, `tokio::time::sleep_until`, `u64::checked_add`, `ClockTimestampProduct::encode`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::info!`.
//!   Outcome: emits the retry-wait and outcome `tracing::info!` events inside `OS_CLOCK_ADAPTER_SPAN_NAME` and returns `ClockCallFuture` resolving to `Ok(ClockTimestampProduct)` carrying `ClockTimestampForm::RetryWindowCompleted(bounds)` with `waited_millis == computed_wait_millis`.
//! - `BRANCH-OS-CLOCK-WAIT-RETRY-CALL-DEADLINE-EXCEEDED`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed for `RetryBackoffWait`, and `computed_wait_millis > self.settings.call_deadline_millis()` (or the retry-wait call deadline elapses before completion).
//!   Decision: emits a structured `tracing::warn!` deadline event naming `OsClockSettingKey::CallDeadlineMillis.name()` (`"call_deadline_millis"`), `deadline_millis`, `operation` (`ClockOperationKind::RetryBackoffWait`), and `ClockDisposition::PreEffectFailure.name()`, constructs `OsClockError::new` with `OsClockErrorDetail::CallDeadlineExceeded { operation: ClockOperationKind::RetryBackoffWait, deadline_millis }`, and maps it via `OsClockError::into_clock_error` leaving zero irreversible effect and zero store custody.
//!   Dependency: `OsClockSettings::call_deadline_millis`, `OsClockSettingKey::name`, `OsClockError::new`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits the setting-named deadline and outcome `tracing::warn!` events inside `OS_CLOCK_ADAPTER_SPAN_NAME` and returns `ClockCallFuture` resolving to `Err(ClockError)` (`ClockDisposition::PreEffectFailure`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::CallDeadlineExceeded { operation: ClockOperationKind::RetryBackoffWait, deadline_millis }`).
//! - `BRANCH-OS-CLOCK-WAIT-RETRY-CANCELLED-ON-DROP`: Condition: caller drops the returned `ClockCallFuture` before polling it or mid-`RetryBackoffWait`.
//!   Decision: deferring all work inside `Box::pin(async move { ... }.instrument(span))` guarantees zero pre-poll timer or state mutation when dropped unpolled, and dropping a pending future deregisters the pending Tokio sleep timer cleanly.
//!   Dependency: `tokio::time::sleep_until` and `tracing::Instrument::instrument`.
//!   Outcome: the wait cancels cleanly with zero pre-poll mutation, zero leaked tasks, zero side effects, and zero store custody, and returns no value.
//! - `BRANCH-OS-CLOCK-WAIT-RETRY-READING-OUT-OF-RANGE`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed for `RetryBackoffWait`, and pre-wait or post-wait monotonic millisecond conversion overflows `u64::try_from`, exceeds `OS_CLOCK_MAX_REPRESENTABLE_MILLIS`, monotonic `checked_duration_since(self.monotonic_origin)` returns `None`, or checked arithmetic (`started_monotonic_millis.checked_add(computed_wait_millis)` or `tokio::time::Instant::checked_add`) overflows.
//!   Decision: refuses non-representable, regressed, or overflowing monotonic readings fail-closed via `OsClockError::new` with `OsClockErrorDetail::ReadingOutOfRange { domain, operation: ClockOperationKind::RetryBackoffWait }` and maps it via `OsClockError::into_clock_error`.
//!   Dependency: `u64::try_from`, `u64::checked_add`, `tokio::time::Instant::checked_duration_since`, `tokio::time::Instant::checked_add`, `OsClockError::new`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside `OS_CLOCK_ADAPTER_SPAN_NAME` and returns `ClockCallFuture` resolving to `Err(ClockError)` (`ClockDisposition::PreEffectFailure`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::ReadingOutOfRange { domain, operation: ClockOperationKind::RetryBackoffWait }`).
//! - `BRANCH-OS-CLOCK-WAIT-RETRY-POST-SAMPLE-VALUE-REFUSAL`: Condition: `accept_clock_forms`, `request_product.decode_receipt`, and `RetryBackoffWait` timer execution succeed, and `ClockTimestampProduct::encode` returns `Err(source)`.
//!   Decision: wraps `source` unchanged via `OsClockError::from(source)` and maps it via `OsClockError::into_clock_error`.
//!   Dependency: `ClockTimestampProduct::encode`, `OsClockError::from`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside `OS_CLOCK_ADAPTER_SPAN_NAME` and returns `ClockCallFuture` resolving to `Err(ClockError)` (`ClockDisposition::ValueRefusal`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::ClockDeclaration(source)`).

mod backend;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_operations_and_faults;
#[cfg(test)]
mod test_os_faults;
#[cfg(test)]
mod test_telemetry;

use std::fmt;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use clock_port::acceptance::{
    AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload, accept_clock_forms,
};
use clock_port::declaration::{
    ClockDeclaration, ClockDeclarationError, ClockOperationKind, ClockRequestForm,
    ClockRequestView, ClockTimestampForm, ClockTimestampProduct, ClockTimestampView,
    EncodeClockTimestampParams, EvaluateFreshnessParams, FreshnessWindowBounds, RetryBackoffBounds,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use clock_port::port::{
    ClockCallFuture, ClockInvocationEnvelope, ClockPortParams, ClockPortPayload, ClockPortReturn,
    IClockPort,
};
use tokio::time::{Instant as TokioInstant, sleep_until};
use tracing::Instrument;

use crate::declaration::{OS_CLOCK_IDENTIFIER, OsClockDeclaration, OsClockDeclarationError};
use crate::error::{OsClockError, OsClockErrorConstructorParams, OsClockErrorDetail};
use crate::settings::OsClockSettings;

use self::backend::RetrySleepTargetParams;
#[cfg(test)]
use self::interface::InternalClockBackend;
pub use self::interface::{
    OS_CLOCK_ADAPTER_SPAN_NAME, OsClockAdapter, OsClockAdapterConstructorParams,
    OsClockAdapterReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    OsClockAdapterConstructorParamsOverrides, build_os_clock_adapter,
    build_os_clock_adapter_constructor_params,
};
use self::telemetry::{
    emit_deadline_exceeded_event, emit_err_outcome_event, emit_ok_outcome_event,
    emit_retry_wait_completed_event, encode_lowercase_hex, format_run_key,
};

struct FreshnessExecutionParams {
    bounds: FreshnessWindowBounds,
    output_form: ClockTimestampForm,
    anchor_millis: u64,
    require_nonzero_unix_anchor: bool,
}

struct RetryExecutionParams {
    bounds: RetryBackoffBounds,
    output_form: ClockTimestampForm,
    attempt_index: u32,
    computed_wait_millis: u64,
}

fn receipt_form_refusal_error(expected_slot: ClockProductSlot) -> ClockError {
    ClockError::new(ClockErrorConstructorParams {
        disposition: ClockDisposition::ValueRefusal,
        cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
            expected_slot,
        }),
    })
}

fn create_adapter_span(idempotency_key: &StageIdempotencyKey) -> tracing::Span {
    let run_key = format_run_key(idempotency_key);
    let stage_id = encode_lowercase_hex(idempotency_key.stage_identity_digest());
    let member_id = OS_CLOCK_IDENTIFIER.name();
    tracing::info_span!(
        OS_CLOCK_ADAPTER_SPAN_NAME,
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = member_id,
    )
}

const fn request_view_operation(view: ClockRequestView) -> ClockOperationKind {
    match view {
        ClockRequestView::WallClockSample => ClockOperationKind::WallClockSample,
        ClockRequestView::MonotonicSample => ClockOperationKind::MonotonicSample,
        ClockRequestView::FreshnessWindowCheck { .. } => ClockOperationKind::FreshnessWindowCheck,
        ClockRequestView::RetryBackoffWait { .. } => ClockOperationKind::RetryBackoffWait,
    }
}

impl OsClockAdapter {
    /// Validates holder-scoped authority containment against admitted [`OsClockSettings`] and constructs a `Send + Sync + 'static` [`OsClockAdapter`] capturing a private monotonic origin.
    pub fn try_new(params: OsClockAdapterConstructorParams) -> OsClockAdapterReturn {
        let settings_scope = params.settings.authority_scope();
        let declared_scope = params.declaration.granted_authority_scope();
        if !settings_scope.permits_scope(declared_scope) {
            return Err(OsClockDeclarationError::AuthorityScopeWideningRefused {
                current_scope: settings_scope,
                requested_scope: declared_scope,
            });
        }
        Ok(Self {
            settings: params.settings,
            declaration: params.declaration,
            monotonic_origin: TokioInstant::now(),
            #[cfg(test)]
            backend: InternalClockBackend::Live,
        })
    }

    #[cfg(test)]
    fn with_test_backend(
        params: OsClockAdapterConstructorParams,
        backend: InternalClockBackend,
    ) -> OsClockAdapterReturn {
        let mut adapter = Self::try_new(params)?;
        adapter.backend = backend;
        Ok(adapter)
    }

    /// Returns a copy of this adapter's admitted holder-scoped [`OsClockSettings`].
    #[must_use]
    pub const fn settings(&self) -> OsClockSettings {
        self.settings
    }

    /// Borrows this adapter's validated static [`OsClockDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &OsClockDeclaration {
        &self.declaration
    }

    /// Borrows the sealed [`ClockDeclaration`] for composition-root `WiredClockMember` wiring and fold inspection.
    #[must_use]
    pub fn clock_declaration(&self) -> &ClockDeclaration {
        self.declaration.clock_declaration()
    }

    fn execute_wall_clock_sample(
        &self,
        output_form: ClockTimestampForm,
    ) -> Result<ClockTimestampProduct, OsClockError> {
        let unix_millis = self.sample_wall_clock(ClockOperationKind::WallClockSample)?;
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: output_form,
            view: ClockTimestampView::WallClock { unix_millis },
        })
        .map_err(OsClockError::from)
    }

    fn execute_monotonic_sample(
        &self,
        output_form: ClockTimestampForm,
    ) -> Result<ClockTimestampProduct, OsClockError> {
        let reading = self.sample_monotonic(ClockOperationKind::MonotonicSample)?;
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: output_form,
            view: ClockTimestampView::Monotonic {
                monotonic_millis: reading.millis,
            },
        })
        .map_err(OsClockError::from)
    }

    fn execute_freshness_window_check(
        &self,
        params: FreshnessExecutionParams,
    ) -> Result<ClockTimestampProduct, OsClockError> {
        let evaluated_unix_millis =
            self.sample_wall_clock(ClockOperationKind::FreshnessWindowCheck)?;
        let monotonic_reading = self.sample_monotonic(ClockOperationKind::FreshnessWindowCheck)?;
        let evaluated_millis = if params.require_nonzero_unix_anchor {
            evaluated_unix_millis
        } else {
            monotonic_reading.millis
        };
        let evaluation = params
            .bounds
            .evaluate_freshness(EvaluateFreshnessParams {
                anchor_millis: params.anchor_millis,
                evaluated_millis,
                require_nonzero_unix_anchor: params.require_nonzero_unix_anchor,
            })
            .map_err(OsClockError::from)?;
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: params.output_form,
            view: ClockTimestampView::FreshnessEvaluated {
                anchor_millis: params.anchor_millis,
                evaluated_unix_millis,
                evaluated_monotonic_millis: monotonic_reading.millis,
                require_nonzero_unix_anchor: params.require_nonzero_unix_anchor,
                evaluation,
            },
        })
        .map_err(OsClockError::from)
    }

    async fn execute_retry_backoff_wait(
        &self,
        params: RetryExecutionParams,
    ) -> Result<ClockTimestampProduct, OsClockError> {
        let deadline_millis = self.settings.call_deadline_millis();
        if params.computed_wait_millis > deadline_millis {
            emit_deadline_exceeded_event(ClockOperationKind::RetryBackoffWait, deadline_millis);
            return Err(OsClockError::new(OsClockErrorConstructorParams {
                detail: OsClockErrorDetail::CallDeadlineExceeded {
                    operation: ClockOperationKind::RetryBackoffWait,
                    deadline_millis,
                },
            }));
        }
        let pre_wait = self.sample_monotonic(ClockOperationKind::RetryBackoffWait)?;
        let target_instant = self.compute_retry_sleep_target(RetrySleepTargetParams {
            wait_start: pre_wait.instant,
            started_monotonic_millis: pre_wait.millis,
            computed_wait_millis: params.computed_wait_millis,
        })?;
        sleep_until(target_instant).await;
        let post_wait = self.sample_monotonic(ClockOperationKind::RetryBackoffWait)?;
        let product = ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: params.output_form,
            view: ClockTimestampView::RetryWindowCompleted {
                started_monotonic_millis: pre_wait.millis,
                completed_monotonic_millis: post_wait.millis,
                waited_millis: params.computed_wait_millis,
            },
        })
        .map_err(OsClockError::from)?;
        emit_retry_wait_completed_event(
            params.bounds,
            params.attempt_index,
            params.computed_wait_millis,
        );
        Ok(product)
    }
}

impl fmt::Debug for OsClockAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OsClockAdapter")
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .finish_non_exhaustive()
    }
}

impl IClockPort for OsClockAdapter {
    fn read(&self, params: ClockPortParams, payload: ClockPortPayload) -> ClockPortReturn {
        let span = create_adapter_span(&payload.idempotency_key);
        span.in_scope(|| {
            let planned_request_op = params.plan_params.requested_form.operation_kind();
            let planned_output_op = params
                .plan_params
                .requested_form
                .expected_output_form()
                .operation_kind();

            let request_product = match payload.envelope {
                ClockInvocationEnvelope::ResumeByKey => {
                    let error = receipt_form_refusal_error(ClockProductSlot::RequestInput);
                    emit_err_outcome_event(planned_request_op, planned_output_op, &error);
                    return Err(error);
                }
                ClockInvocationEnvelope::Fresh(product) => product,
            };

            if !params.plan_params.requested_form.is_read() {
                let error = receipt_form_refusal_error(ClockProductSlot::RequestInput);
                emit_err_outcome_event(planned_request_op, planned_output_op, &error);
                return Err(error);
            }

            let accept_deps = AcceptClockFormsDeps {};
            let accepted_forms = match accept_clock_forms(
                &accept_deps,
                AcceptClockFormsParams {
                    declaration: self.declaration.clock_declaration().clone(),
                    plan_params: params.plan_params,
                },
                AcceptClockFormsPayload {
                    request_form: request_product.form(),
                },
            ) {
                Ok(accepted) => accepted,
                Err(_) => {
                    let error = receipt_form_refusal_error(ClockProductSlot::RequestInput);
                    emit_err_outcome_event(planned_request_op, planned_output_op, &error);
                    return Err(error);
                }
            };

            let request_op = accepted_forms.accepted_request_form.operation_kind();
            let output_op = accepted_forms.emitted_timestamp_form.operation_kind();
            let request_view =
                match request_product.decode_receipt(accepted_forms.accepted_request_form) {
                    Ok(view) => view,
                    Err(source) => {
                        let error = OsClockError::from(source).into_clock_error();
                        emit_err_outcome_event(request_op, output_op, &error);
                        return Err(error);
                    }
                };

            let outcome = match (accepted_forms.accepted_request_form, request_view) {
                (ClockRequestForm::WallClockSample, ClockRequestView::WallClockSample) => {
                    self.execute_wall_clock_sample(accepted_forms.emitted_timestamp_form)
                }
                (ClockRequestForm::MonotonicSample, ClockRequestView::MonotonicSample) => {
                    self.execute_monotonic_sample(accepted_forms.emitted_timestamp_form)
                }
                (
                    ClockRequestForm::FreshnessWindowCheck(bounds),
                    ClockRequestView::FreshnessWindowCheck {
                        anchor_millis,
                        require_nonzero_unix_anchor,
                    },
                ) => self.execute_freshness_window_check(FreshnessExecutionParams {
                    bounds,
                    output_form: accepted_forms.emitted_timestamp_form,
                    anchor_millis,
                    require_nonzero_unix_anchor,
                }),
                (
                    ClockRequestForm::WallClockSample
                    | ClockRequestForm::MonotonicSample
                    | ClockRequestForm::FreshnessWindowCheck(_)
                    | ClockRequestForm::RetryBackoffWait(_),
                    ClockRequestView::WallClockSample
                    | ClockRequestView::MonotonicSample
                    | ClockRequestView::FreshnessWindowCheck { .. }
                    | ClockRequestView::RetryBackoffWait { .. },
                ) => Err(OsClockError::from(
                    ClockDeclarationError::FormViewOperationMismatch {
                        form_operation: request_op,
                        view_operation: request_view_operation(request_view),
                    },
                )),
            };

            match outcome {
                Ok(product) => {
                    emit_ok_outcome_event(request_op, output_op);
                    Ok(product)
                }
                Err(os_error) => {
                    let error = os_error.into_clock_error();
                    emit_err_outcome_event(request_op, output_op, &error);
                    Err(error)
                }
            }
        })
    }

    fn wait_retry<'a>(
        &'a self,
        params: ClockPortParams,
        payload: ClockPortPayload,
    ) -> ClockCallFuture<'a> {
        let span = create_adapter_span(&payload.idempotency_key);
        Box::pin(
            async move {
                let planned_request_op = params.plan_params.requested_form.operation_kind();
                let planned_output_op = params
                    .plan_params
                    .requested_form
                    .expected_output_form()
                    .operation_kind();

                let request_product = match payload.envelope {
                    ClockInvocationEnvelope::ResumeByKey => {
                        let error = receipt_form_refusal_error(ClockProductSlot::RequestInput);
                        emit_err_outcome_event(planned_request_op, planned_output_op, &error);
                        return Err(error);
                    }
                    ClockInvocationEnvelope::Fresh(product) => product,
                };

                if params.plan_params.requested_form.is_read() {
                    let error = receipt_form_refusal_error(ClockProductSlot::RequestInput);
                    emit_err_outcome_event(planned_request_op, planned_output_op, &error);
                    return Err(error);
                }

                let accept_deps = AcceptClockFormsDeps {};
                let accepted_forms = match accept_clock_forms(
                    &accept_deps,
                    AcceptClockFormsParams {
                        declaration: self.declaration.clock_declaration().clone(),
                        plan_params: params.plan_params,
                    },
                    AcceptClockFormsPayload {
                        request_form: request_product.form(),
                    },
                ) {
                    Ok(accepted) => accepted,
                    Err(_) => {
                        let error = receipt_form_refusal_error(ClockProductSlot::RequestInput);
                        emit_err_outcome_event(planned_request_op, planned_output_op, &error);
                        return Err(error);
                    }
                };

                let request_op = accepted_forms.accepted_request_form.operation_kind();
                let output_op = accepted_forms.emitted_timestamp_form.operation_kind();
                let request_view =
                    match request_product.decode_receipt(accepted_forms.accepted_request_form) {
                        Ok(view) => view,
                        Err(source) => {
                            let error = OsClockError::from(source).into_clock_error();
                            emit_err_outcome_event(request_op, output_op, &error);
                            return Err(error);
                        }
                    };

                let outcome = match (accepted_forms.accepted_request_form, request_view) {
                    (
                        ClockRequestForm::RetryBackoffWait(bounds),
                        ClockRequestView::RetryBackoffWait {
                            attempt_index,
                            jitter_millis: _,
                            computed_wait_millis,
                        },
                    ) => {
                        self.execute_retry_backoff_wait(RetryExecutionParams {
                            bounds,
                            output_form: accepted_forms.emitted_timestamp_form,
                            attempt_index,
                            computed_wait_millis,
                        })
                        .await
                    }
                    (
                        ClockRequestForm::WallClockSample
                        | ClockRequestForm::MonotonicSample
                        | ClockRequestForm::FreshnessWindowCheck(_)
                        | ClockRequestForm::RetryBackoffWait(_),
                        ClockRequestView::WallClockSample
                        | ClockRequestView::MonotonicSample
                        | ClockRequestView::FreshnessWindowCheck { .. }
                        | ClockRequestView::RetryBackoffWait { .. },
                    ) => Err(OsClockError::from(
                        ClockDeclarationError::FormViewOperationMismatch {
                            form_operation: request_op,
                            view_operation: request_view_operation(request_view),
                        },
                    )),
                };

                match outcome {
                    Ok(product) => {
                        emit_ok_outcome_event(request_op, output_op);
                        Ok(product)
                    }
                    Err(os_error) => {
                        let error = os_error.into_clock_error();
                        emit_err_outcome_event(request_op, output_op, &error);
                        Err(error)
                    }
                }
            }
            .instrument(span),
        )
    }
}
