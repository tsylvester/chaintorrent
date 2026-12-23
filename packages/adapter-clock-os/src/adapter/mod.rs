//! `Send`-future `IClockPort` operating-system adapter over non-blocking wall-clock, monotonic, freshness-window, and cancel-safe retry-backoff timers with contract runners over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], and [`clock_port::call`].
//!
//! This process-boundary adapter folder depends exclusively on [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::acceptance`], [`clock_port::call`], private `tokio::time` non-blocking timers, and the workspace's direct `tracing` instrumentation facade (plus `clock_port::port_substitute` behind `test-support` and `test`, and `telemetry_capture::capture` behind `#[cfg(test)]`), with zero sibling concrete or adapter dependencies, zero OS or runtime types leaked onto the public surface, zero `unsafe`, zero numeric `as` conversions, zero blocking calls inside `ClockCallFuture`, zero lock guards or borrowed cells held across `.await` points, and zero `Arc` or `Rc`:
//! - Direct instrumentation span constant:
//!   - `OS_CLOCK_ADAPTER_SPAN_NAME` (`"adapter_clock_os.invoke"`): names the direct `tracing::info_span!` attached to every `<OsClockAdapter as IClockPort>::invoke` future via `tracing::Instrument::instrument` (holding zero span guard across `.await`) carrying secret-free `(run_key, stage_id, member_id)` derived from `StageIdempotencyKey` (`scope_kind().name()`, lowercase hex `correlation_id()`, `issued_at_unix_millis()`, and lowercase hex `stage_identity_digest()`) and `OS_CLOCK_IDENTIFIER.name()` (`"os_clock"`).
//!   - Every outcome emits a structured `tracing` event inside that span (`tracing::info!` on `Ok`, `tracing::warn!` on `Err`) carrying monotonic telemetry `duration_micros: u64` (`u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)`), canonical `request_form_operation` and `output_form_operation` spellings via `ClockOperationKind::name`, and on `Err` `ClockDisposition::name`, `cause_kind` (`ClockRefusalKind::name` or `"member_source"`), `failure_kind` (`OsClockFailureKind::name` or `"none"`), and `refusal_slot` (`ClockProductSlot::name` or `"none"`).
//!   - Every elapsed operational call deadline emits a structured `tracing::warn!` event inside the span naming `OsClockSettingKey::CallDeadlineMillis.name()` (`"call_deadline_millis"`), `deadline_millis`, `operation`, and `ClockDisposition::PreEffectFailure.name()`, and every completed `XA-10` `RetryBackoffWait` emits a structured `tracing::info!` event naming `OsClockSettingKey::CallDeadlineMillis.name()`, `attempt_index`, `waited_millis`, `max_ceiling_millis`, and whether `waited_millis == bounds.max_ceiling_millis()` so shipped operational defaults remain tunable from observed operation.
//!   - Instrumentation assertions in `#[cfg(test)]` tests capture and verify all spans, outcome events, and setting-named events exclusively through `telemetry_capture::capture` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`, zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache` calls).
//! - Public adapter constructor parameters, return alias, and `IClockPort` adapter struct (one adapter struct in this folder, omitting `Default` on every production struct and exporting zero standalone functions beside the adapter):
//!   - `OsClockAdapterConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `pub settings: OsClockSettings` from [`crate::settings`] and `pub declaration: OsClockDeclaration` from [`crate::declaration`].
//!     Rationale: `OS_CLOCK_HAS_INNER_FAMILY_SELECTIONS` in [`crate::declaration`] is `false`, so post-fold adapter construction receives only the holder's admitted operational `OsClockSettings` (carrying `authority_scope()` and `call_deadline_millis()`) and static `OsClockDeclaration` (carrying `ClockDeclaration`, `ClockIdentifier::OsClock`, `granted_authority_scope()`, and `accepted_request_forms()`) with zero unused collaborator handles and zero OS or runtime types.
//!   - `OsClockAdapterReturn` (`Result<OsClockAdapter, OsClockDeclarationError>`), refusing mismatched holder scopes before runtime execution with `OsClockDeclarationError::AuthorityScopeWideningRefused` from [`crate::declaration`] rather than inventing a redundant error type.
//!   - `OsClockAdapter` (`Send + Sync + 'static`, omitting `Default` and `Clone`, implementing secret-free `std::fmt::Debug` exposing `settings` and `declaration` via `DebugStruct::finish_non_exhaustive` while keeping private monotonic origin and OS time backend confined, and implementing `IClockPort` from [`clock_port::port`]):
//!     - Constructed exclusively via `OsClockAdapter::try_new(params: OsClockAdapterConstructorParams) -> OsClockAdapterReturn`, validating `params.settings.authority_scope().permits_scope(params.declaration.granted_authority_scope())` and capturing `tokio::time::Instant::now()` as its private monotonic origin (which falls back safely to `std::time::Instant::now()` outside an active Tokio runtime without panicking).
//!     - Exposes `settings(&self) -> OsClockSettings`, `declaration(&self) -> &OsClockDeclaration`, and `clock_declaration(&self) -> &ClockDeclaration` for composition-root `WiredClockMember` wiring and inspection.
//!     - Implements `<OsClockAdapter as IClockPort>::invoke<'a>(&'a self, params: ClockPortParams, payload: ClockPortPayload) -> ClockCallFuture<'a>`:
//!       - Enforces pre-decode receipt acceptance on `ClockInvocationEnvelope::ResumeByKey` (refused fail-closed because `OS_CLOCK_PERFORMS_IRREVERSIBLE_EFFECT` is `false` with zero durable store custody) and on `ClockInvocationEnvelope::Fresh(request_product)` via `accept_clock_forms` from [`clock_port::acceptance`] ahead of `ClockRequestProduct::decode_receipt`, returning `Err(ClockError)` pairing `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })` without calling OS clocks or timers.
//!       - Decodes `request_product` exclusively via `ClockRequestProduct::decode_receipt(accepted_forms.accepted_request_form)`, mapping any `ClockDeclarationError` unchanged into `OsClockError::from(source).into_clock_error()` (`ClockDisposition::ValueRefusal`, opaque `OsClockError` recoverable by reference via `ClockError::downcast_member_source::<OsClockError>()`).
//!       - Samples OS wall-clock readings via `std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)` (validating `OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS..=OS_CLOCK_MAX_REPRESENTABLE_MILLIS` with `u64::try_from`, confining pre-epoch `SystemTimeError` via `OsClockError::from_system_time_error`) and OS monotonic ticks via `tokio::time::Instant::now().checked_duration_since(self.monotonic_origin)` (validating `0..=OS_CLOCK_MAX_REPRESENTABLE_MILLIS` with `u64::try_from`).
//!       - Evaluates `XA-06` `FreshnessWindowCheck(bounds)` by sampling both wall-clock and monotonic readings, selecting `evaluated_unix_millis` when `require_nonzero_unix_anchor` is `true` and `evaluated_monotonic_millis` when `false`, delegating classification to `FreshnessWindowBounds::evaluate_freshness` (`FreshWithinWindow`, `StalePastWindow`, `ClockRegressionDetected`), and encoding `ClockTimestampView::FreshnessEvaluated` under `ClockEncodingVersion::V1`.
//!       - Executes cancel-safe non-blocking `XA-10` `RetryBackoffWait(bounds)` under `self.settings.call_deadline_millis()`: refuses `computed_wait_millis > deadline_millis` fail-closed with `CallDeadlineExceeded` (`ClockDisposition::PreEffectFailure`), checks `started_monotonic_millis.checked_add(computed_wait_millis)` and `Instant::checked_add` against `OS_CLOCK_MAX_REPRESENTABLE_MILLIS`, and awaits `tokio::time::sleep_until` until `max(wait_start + computed_wait_millis, monotonic_origin + (started_monotonic_millis + computed_wait_millis))` so millisecond truncation and timer-wheel rounding never under-sleep or trigger `MonotonicCompletionRegression`, while dropping the pending `ClockCallFuture` deregisters the Tokio timer cleanly with zero leaked tasks and zero side effects.
//!         Rationale: computing `target_instant` as the maximum of `wait_start + computed_wait_millis` and `monotonic_origin + (started_monotonic_millis + computed_wait_millis)` guarantees both full elapsed wait duration and integer `completed_monotonic_millis >= started_monotonic_millis + computed_wait_millis` across host OS timer granularities while advancing instantaneously to the exact target under Tokio's paused virtual clock in deterministic tests.
//!       - Confines all OS clock/timer and operational deadline failures inside uniquely owned `OsClockError` from [`crate::error`] (`WallClockBeforeUnixEpoch`, `ReadingOutOfRange`, `TimerUnavailable`, `CallDeadlineExceeded`, `OperationCancelled`, all classified `ClockDisposition::PreEffectFailure`; and post-sample `ClockDeclaration` codec/validation refusals classified `ClockDisposition::ValueRefusal`) and surfaces them unchanged through `OsClockError::into_clock_error` without ever emitting `SettledPostEffectFailure` or `AmbiguousInFlightFailure`.
//!       - Encodes every output exclusively via `ClockTimestampProduct::encode` under `accepted_forms.emitted_timestamp_form` and `ClockEncodingVersion::V1`.
//!     - Confines deterministic fault-injection testing to a private `#[cfg(test)]`-only internal clock backend inside this module (zero public test-double variants, zero runtime overhead in non-test builds) so package checks exercise `WallClockBeforeUnixEpoch`, `ReadingOutOfRange`, `TimerUnavailable`, `CallDeadlineExceeded`, `OperationCancelled`, post-sample `ClockDeclaration` refusal, and `run_clock_port_contract`'s `ClockFaultProbeMode::Mandatory` outer-edge `PreEffectFailure` probe through genuine `OsClockAdapter` instances with zero real-time waits.
//! - `#[cfg(any(test, feature = "test-support"))]` builders and contract verification:
//!   - `OsClockAdapterConstructorParamsOverrides` (`Default`, `Debug`, holding `pub settings: Option<OsClockSettings>` and `pub declaration: Option<OsClockDeclaration>`), `build_os_clock_adapter_constructor_params(overrides: OsClockAdapterConstructorParamsOverrides) -> OsClockAdapterConstructorParams` (composing `build_os_clock_settings(Default::default())` from [`crate::settings`] and `build_os_clock_declaration(Default::default())` from [`crate::declaration`] so default settings and declaration share an admitting `ClockAuthorityScope`), and `build_os_clock_adapter(overrides: OsClockAdapterConstructorParamsOverrides) -> OsClockAdapter` constructing a real `OsClockAdapter` via `OsClockAdapter::try_new`.
//!   - In-folder `#[cfg(test)]` verification runs `run_clock_producer_contract` and `run_clock_consumer_contract` from [`clock_port::call`] plus deterministic `run_clock_port_contract` (`ClockFaultProbeMode::Mandatory`) from `clock_port::port_substitute` over real `OsClockAdapter` instances under Tokio's paused virtual clock (`tokio::time` `test-util`, zero real-time waits), alongside an `#[ignore]` out-of-band live host-OS `run_clock_port_contract` (`ClockFaultProbeMode::OmittedForLiveService`, `pre_effect_fault_port: None`) test against live OS wall-clock and real-time timers.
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
//! - `telemetry_capture::capture` (`#[cfg(test)]` via `telemetry-capture` `[dev-dependencies]` with `features = ["test-support"]`)
//!
//! Requirements:
//! - `XA-06`
//! - `XA-10`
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
//! Branches (`<OsClockAdapter as IClockPort>::invoke`):
//! - `BRANCH-OS-CLOCK-INVOKE-RESUME-BY-KEY-REFUSED`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::ResumeByKey` (with `OS_CLOCK_PERFORMS_IRREVERSIBLE_EFFECT` equal to `false`).
//!   Decision: exhaustive `match` on `payload.envelope` refuses key-only store-custody resume on non-irreversible `adapter-clock-os` fail-closed on receipt ahead of `accept_clock_forms`, `ClockRequestProduct::decode_receipt`, and any OS clock or timer call.
//!   Dependency: `ClockError::new`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and returns `ClockCallFuture` resolving to `Err(ClockError)` pairing `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-OS-CLOCK-INVOKE-RECEIPT-FORM-REFUSED`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::Fresh(request_product)` and `accept_clock_forms(&AcceptClockFormsDeps {}, AcceptClockFormsParams { declaration: self.declaration.clock_declaration().clone(), plan_params: params.plan_params }, AcceptClockFormsPayload { request_form: request_product.form() })` returns `Err(composition_refusal)` (covering `StageScopeDeniesOperation`, `InsufficientGrantedAuthority`, `RequestedFormNotDeclared`, `UnacceptedSlotDescriptor`, or `InputDivergesFromStagePlan`, whose `composition_refusal.refused_slot()` equals `CLOCK_REQUEST_INPUT_SLOT`).
//!   Decision: refuses authority-scope denial or widening, undeclared request form or bound profile, or stage-plan versus input-product form divergence fail-closed on receipt ahead of `ClockRequestProduct::decode_receipt` and ahead of any OS clock or timer call.
//!   Dependency: `OsClockDeclaration::clock_declaration`, `ClockRequestProduct::form`, `accept_clock_forms`, `ClockCompositionRefusal::refused_slot`, `ClockError::new`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and returns `ClockCallFuture` resolving to `Err(ClockError)` pairing `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-OS-CLOCK-INVOKE-DECODE-VALUE-REFUSAL`: Condition: `payload.envelope` matches `ClockInvocationEnvelope::Fresh(request_product)`, `accept_clock_forms` returns `Ok(accepted_forms)`, and `request_product.decode_receipt(accepted_forms.accepted_request_form)` returns `Err(source)`.
//!   Decision: surfaces malformed or out-of-bounds canonical request bytes fail-closed via `OsClockError::from(source)` and `OsClockError::into_clock_error` without invoking OS clock or timer calls.
//!   Dependency: `accept_clock_forms`, `ClockRequestProduct::decode_receipt`, `OsClockError::from`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and returns `ClockCallFuture` resolving to `Err(ClockError)` (`ClockDisposition::ValueRefusal`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::ClockDeclaration(source)`).
//! - `BRANCH-OS-CLOCK-INVOKE-WALL-CLOCK-SAMPLE`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed with `ClockRequestView::WallClockSample`, OS wall-clock sampling returns `unix_millis` within `OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS..=OS_CLOCK_MAX_REPRESENTABLE_MILLIS`, and `ClockTimestampProduct::encode` admits `ClockTimestampView::WallClock { unix_millis }` under `ClockTimestampForm::WallClock` and `ClockEncodingVersion::V1`.
//!   Decision: samples non-blocking OS calendar wall-clock time via `std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)`, checks `u64::try_from` and range bounds with zero numeric `as` casts, and encodes `ClockTimestampProduct`.
//!   Dependency: `std::time::SystemTime::now`, `std::time::SystemTime::duration_since`, `u64::try_from`, `ClockTimestampProduct::encode`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::info!`.
//!   Outcome: emits a structured `tracing::info!` outcome event inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and returns `ClockCallFuture` resolving to `Ok(ClockTimestampProduct)` carrying `ClockTimestampForm::WallClock`.
//! - `BRANCH-OS-CLOCK-INVOKE-MONOTONIC-SAMPLE`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed with `ClockRequestView::MonotonicSample`, OS monotonic elapsed sampling since `self.monotonic_origin` returns `monotonic_millis` within `0..=OS_CLOCK_MAX_REPRESENTABLE_MILLIS`, and `ClockTimestampProduct::encode` admits `ClockTimestampView::Monotonic { monotonic_millis }` under `ClockTimestampForm::Monotonic` and `ClockEncodingVersion::V1`.
//!   Decision: samples non-blocking monotonic elapsed duration via `tokio::time::Instant::now().checked_duration_since(self.monotonic_origin)`, checks `u64::try_from` and `OS_CLOCK_MAX_REPRESENTABLE_MILLIS` with zero numeric `as` casts, and encodes `ClockTimestampProduct`.
//!   Dependency: `tokio::time::Instant::now`, `tokio::time::Instant::checked_duration_since`, `u64::try_from`, `ClockTimestampProduct::encode`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::info!`.
//!   Outcome: emits a structured `tracing::info!` outcome event inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and returns `ClockCallFuture` resolving to `Ok(ClockTimestampProduct)` carrying `ClockTimestampForm::Monotonic`.
//! - `BRANCH-OS-CLOCK-INVOKE-FRESHNESS-WINDOW-CHECK`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed with `ClockRequestForm::FreshnessWindowCheck(bounds)` and `ClockRequestView::FreshnessWindowCheck { anchor_millis, require_nonzero_unix_anchor }`, OS wall-clock and monotonic sampling both succeed within `OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS..=OS_CLOCK_MAX_REPRESENTABLE_MILLIS` and `0..=OS_CLOCK_MAX_REPRESENTABLE_MILLIS`, `bounds.evaluate_freshness` returns `Ok(evaluation)` (`FreshWithinWindow`, `StalePastWindow`, or `ClockRegressionDetected`), and `ClockTimestampProduct::encode` admits `ClockTimestampView::FreshnessEvaluated` under `ClockTimestampForm::FreshnessEvaluated(bounds)` and `ClockEncodingVersion::V1`.
//!   Decision: selects `evaluated_unix_millis` when `require_nonzero_unix_anchor` is `true` and `evaluated_monotonic_millis` when `false`, delegates `XA-06` `τ_soft`/`τ_wallet` freshness classification to `FreshnessWindowBounds::evaluate_freshness`, and encodes `ClockTimestampProduct`.
//!   Dependency: `std::time::SystemTime::now`, `tokio::time::Instant::now`, `tokio::time::Instant::checked_duration_since`, `FreshnessWindowBounds::evaluate_freshness`, `ClockTimestampProduct::encode`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::info!`.
//!   Outcome: emits a structured `tracing::info!` outcome event inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and returns `ClockCallFuture` resolving to `Ok(ClockTimestampProduct)` carrying `ClockTimestampForm::FreshnessEvaluated(bounds)`.
//! - `BRANCH-OS-CLOCK-INVOKE-RETRY-BACKOFF-WAIT`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed with `ClockRequestForm::RetryBackoffWait(bounds)` and `ClockRequestView::RetryBackoffWait { attempt_index, computed_wait_millis, .. }`, `computed_wait_millis <= self.settings.call_deadline_millis()`, pre-wait monotonic sampling succeeds, and checked arithmetic (`started_monotonic_millis.checked_add(computed_wait_millis)` and target `tokio::time::Instant::checked_add`) stays within `OS_CLOCK_MAX_REPRESENTABLE_MILLIS`.
//!   Cancel-safe non-blocking `tokio::time::sleep_until` completes without blocking worker threads or holding any lock guard across `.await`, post-wait monotonic sampling yields `completed_monotonic_millis >= started_monotonic_millis + computed_wait_millis` within `OS_CLOCK_MAX_REPRESENTABLE_MILLIS`, and `ClockTimestampProduct::encode` admits `ClockTimestampView::RetryWindowCompleted` under `ClockTimestampForm::RetryWindowCompleted(bounds)` and `ClockEncodingVersion::V1`.
//!   Decision: awaits `tokio::time::sleep_until` to `max(wait_start + computed_wait_millis, monotonic_origin + (started_monotonic_millis + computed_wait_millis))`, emits a structured `tracing::info!` retry-wait event naming `OsClockSettingKey::CallDeadlineMillis.name()`, `attempt_index`, `waited_millis`, `max_ceiling_millis`, and whether `waited_millis == bounds.max_ceiling_millis()`, and encodes `ClockTimestampProduct`.
//!   Dependency: `OsClockSettings::call_deadline_millis`, `OsClockSettingKey::name`, `tokio::time::Instant::now`, `tokio::time::Instant::checked_duration_since`, `tokio::time::Instant::checked_add`, `tokio::time::sleep_until`, `u64::checked_add`, `ClockTimestampProduct::encode`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::info!`.
//!   Outcome: emits the retry-wait and outcome `tracing::info!` events inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and returns `ClockCallFuture` resolving to `Ok(ClockTimestampProduct)` carrying `ClockTimestampForm::RetryWindowCompleted(bounds)` with `waited_millis == computed_wait_millis`.
//! - `BRANCH-OS-CLOCK-INVOKE-CALL-DEADLINE-EXCEEDED`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed, and the admitted operational deadline `deadline_millis = self.settings.call_deadline_millis()` is exceeded (`computed_wait_millis > deadline_millis` on `RetryBackoffWait` or operational timeout expiry before clock/timer completion).
//!   Decision: emits a structured `tracing::warn!` deadline event naming `OsClockSettingKey::CallDeadlineMillis.name()` (`"call_deadline_millis"`), `deadline_millis`, `operation`, and `ClockDisposition::PreEffectFailure.name()`, constructs `OsClockError::new` with `OsClockErrorDetail::CallDeadlineExceeded { operation, deadline_millis }`, and maps it via `OsClockError::into_clock_error` leaving zero irreversible effect and zero store custody.
//!   Dependency: `OsClockSettings::call_deadline_millis`, `OsClockSettingKey::name`, `OsClockError::new`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits the setting-named deadline and outcome `tracing::warn!` events inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and returns `ClockCallFuture` resolving to `Err(ClockError)` (`ClockDisposition::PreEffectFailure`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::CallDeadlineExceeded { operation, deadline_millis }`).
//! - `BRANCH-OS-CLOCK-INVOKE-OPERATION-CANCELLED`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed, and the cancel-safe invocation observes pre-completion cancellation (or the caller drops the pending `ClockCallFuture` mid-`RetryBackoffWait`, deregistering the Tokio sleep timer cleanly with zero leaked tasks, zero side effects, and zero store custody).
//!   Decision: classifies observed pre-completion cancellation via `OsClockError::new` with `OsClockErrorDetail::OperationCancelled { operation }` and maps it via `OsClockError::into_clock_error`.
//!   Dependency: `OsClockError::new`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: dropping the pending `ClockCallFuture` cancels cleanly with zero side effects; an observed cancellation emits a structured `tracing::warn!` outcome event inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and resolves to `Err(ClockError)` (`ClockDisposition::PreEffectFailure`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::OperationCancelled { operation }`).
//! - `BRANCH-OS-CLOCK-INVOKE-WALL-CLOCK-BEFORE-UNIX-EPOCH`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed for `WallClockSample` or `FreshnessWindowCheck`, and OS wall-clock sampling returns `Err(sys_err)` from `duration_since(std::time::UNIX_EPOCH)` or yields `unix_millis < OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS` (`0_u64`).
//!   Decision: confines `std::time::SystemTimeError` via `OsClockError::from_system_time_error` (or constructs `OsClockError::new` with `OsClockErrorDetail::WallClockBeforeUnixEpoch { operation }` when `unix_millis == 0_u64`) without leaking `SystemTimeError` publicly and maps it via `OsClockError::into_clock_error`.
//!   Dependency: `OsClockError::from_system_time_error`, `OsClockError::new`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and returns `ClockCallFuture` resolving to `Err(ClockError)` (`ClockDisposition::PreEffectFailure`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::WallClockBeforeUnixEpoch { operation }`).
//! - `BRANCH-OS-CLOCK-INVOKE-READING-OUT-OF-RANGE`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed, and OS wall-clock or monotonic millisecond conversion overflows `u64::try_from`, exceeds `OS_CLOCK_MAX_REPRESENTABLE_MILLIS`, or `RetryBackoffWait` checked arithmetic (`started_monotonic_millis.checked_add(computed_wait_millis)` or `tokio::time::Instant::checked_add`) overflows.
//!   Decision: refuses non-representable or overflowing clock readings fail-closed via `OsClockError::new` with `OsClockErrorDetail::ReadingOutOfRange { domain, operation }` and maps it via `OsClockError::into_clock_error`.
//!   Dependency: `u64::try_from`, `u64::checked_add`, `tokio::time::Instant::checked_add`, `OsClockError::new`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and returns `ClockCallFuture` resolving to `Err(ClockError)` (`ClockDisposition::PreEffectFailure`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::ReadingOutOfRange { domain, operation }`).
//! - `BRANCH-OS-CLOCK-INVOKE-TIMER-UNAVAILABLE`: Condition: `accept_clock_forms` and `request_product.decode_receipt` succeed, and OS clock or timer sampling encounters monotonic clock regression (`checked_duration_since` returning `None`) or a timer subsystem fault.
//!   Decision: constructs `OsClockError::new` with `OsClockErrorDetail::TimerUnavailable { domain, operation }` and maps it via `OsClockError::into_clock_error`.
//!   Dependency: `OsClockError::new`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and returns `ClockCallFuture` resolving to `Err(ClockError)` (`ClockDisposition::PreEffectFailure`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::TimerUnavailable { domain, operation }`).
//! - `BRANCH-OS-CLOCK-INVOKE-POST-SAMPLE-VALUE-REFUSAL`: Condition: `accept_clock_forms`, `request_product.decode_receipt`, and OS clock/timer sampling succeed, and `FreshnessWindowBounds::evaluate_freshness` or `ClockTimestampProduct::encode` returns `Err(source)`.
//!   Decision: wraps `source` unchanged via `OsClockError::from(source)` and maps it via `OsClockError::into_clock_error`.
//!   Dependency: `FreshnessWindowBounds::evaluate_freshness`, `ClockTimestampProduct::encode`, `OsClockError::from`, `OsClockError::into_clock_error`, `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: emits a structured `tracing::warn!` outcome event inside the `(run_key, stage_id, member_id)` span (`OS_CLOCK_ADAPTER_SPAN_NAME`) and returns `ClockCallFuture` resolving to `Err(ClockError)` (`ClockDisposition::ValueRefusal`, `refusal_detail().is_none()`, `downcast_member_source::<OsClockError>()` recovering `OsClockErrorDetail::ClockDeclaration(source)`).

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
use std::time::Instant as StdInstant;

use clock_port::acceptance::{
    AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload, accept_clock_forms,
};
use clock_port::declaration::{
    CLOCK_TIMESTAMP_OUTPUT_SLOT, ClockDeclaration, ClockDeclarationError, ClockOperationKind,
    ClockRequestForm, ClockRequestView, ClockTimestampForm, ClockTimestampProduct,
    ClockTimestampView, EncodeClockTimestampParams, EvaluateFreshnessParams, FreshnessWindowBounds,
    RetryBackoffBounds,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use clock_port::port::{
    ClockCallFuture, ClockInvocationEnvelope, ClockPortParams, ClockPortPayload, IClockPort,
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
        self.check_pre_operation_fault(ClockOperationKind::WallClockSample)?;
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
        self.check_pre_operation_fault(ClockOperationKind::MonotonicSample)?;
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
        self.check_pre_operation_fault(ClockOperationKind::FreshnessWindowCheck)?;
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
        self.check_pre_operation_fault(ClockOperationKind::RetryBackoffWait)?;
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
    fn invoke<'a>(
        &'a self,
        params: ClockPortParams,
        payload: ClockPortPayload,
    ) -> ClockCallFuture<'a> {
        let started_at = StdInstant::now();
        let run_key = format_run_key(&payload.idempotency_key);
        let stage_id = encode_lowercase_hex(payload.idempotency_key.stage_identity_digest());
        let member_id = OS_CLOCK_IDENTIFIER.name();
        let span = tracing::info_span!(
            OS_CLOCK_ADAPTER_SPAN_NAME,
            run_key = run_key.as_str(),
            stage_id = stage_id.as_str(),
            member_id = member_id,
        );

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
                        emit_err_outcome_event(
                            started_at,
                            planned_request_op,
                            planned_output_op,
                            &error,
                        );
                        return Err(error);
                    }
                    ClockInvocationEnvelope::Fresh(product) => product,
                };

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
                    Err(composition_refusal) => {
                        let expected_slot =
                            if composition_refusal.refused_slot() == CLOCK_TIMESTAMP_OUTPUT_SLOT {
                                ClockProductSlot::TimestampOutput
                            } else {
                                ClockProductSlot::RequestInput
                            };
                        let error = receipt_form_refusal_error(expected_slot);
                        emit_err_outcome_event(
                            started_at,
                            planned_request_op,
                            planned_output_op,
                            &error,
                        );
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
                            emit_err_outcome_event(started_at, request_op, output_op, &error);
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
                            view_operation: match request_view {
                                ClockRequestView::WallClockSample => {
                                    ClockOperationKind::WallClockSample
                                }
                                ClockRequestView::MonotonicSample => {
                                    ClockOperationKind::MonotonicSample
                                }
                                ClockRequestView::FreshnessWindowCheck { .. } => {
                                    ClockOperationKind::FreshnessWindowCheck
                                }
                                ClockRequestView::RetryBackoffWait { .. } => {
                                    ClockOperationKind::RetryBackoffWait
                                }
                            },
                        },
                    )),
                };

                match outcome {
                    Ok(product) => {
                        emit_ok_outcome_event(started_at, request_op, output_op);
                        Ok(product)
                    }
                    Err(os_error) => {
                        let error = os_error.into_clock_error();
                        emit_err_outcome_event(started_at, request_op, output_op, &error);
                        Err(error)
                    }
                }
            }
            .instrument(span),
        )
    }
}
