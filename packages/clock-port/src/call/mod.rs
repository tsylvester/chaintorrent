//! `clock-port` family call entrypoints (`read_clock` and `wait_clock_retry`) and `test-support` producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and [`boundary_wrappers::idempotency_primitives`].
//!
//! This family entry folder depends exclusively on [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and [`boundary_wrappers::idempotency_primitives`] (with zero async-runtime, concrete, adapter, or third-party vendor dependencies, zero telemetry reporting, zero `tracing` or `telemetry-capture` dependencies — adapters alone report telemetry — zero `std::time::Instant` or operating-system clock reads, zero numeric `as` conversions, and zero `Arc` or `Rc`), owning the two `clock-port` family call entrypoints (`read_clock` for direct no-deadline time reads and `wait_clock_retry` for future-returning deadlined retry waits) injected into stages, quorum state-view readers, concretes, and adapters alongside reusable `test-support` producer and consumer contract test runners and builders:
//! - Named port-handle, wired-member table, return, sendable future, and function-pointer types (declaring zero inline tuples and zero nested generics in any signature):
//!   - `ClockPortHandle` (`Box<dyn IClockPort>`), uniquely owning a thread-safe (`Send + Sync + 'static`) dynamically dispatchable `IClockPort` adapter or `test-support` port-substitute handle from [`crate::port`] with zero reference sharing (`Arc` or `Rc`) and deterministic single-owner reverse-order teardown.
//!   - `WiredClockMember` (omitting `Default` and `Clone`, implementing secret-free `std::fmt::Debug` exposing `declaration` via `DebugStruct::finish_non_exhaustive` without inspecting opaque adapter state) holding `pub declaration: ClockDeclaration` from [`crate::declaration`] and `pub port: ClockPortHandle`.
//!     Rationale: pairing each constructed holder-scoped `ClockPortHandle` with its validated static `ClockDeclaration` inside `CallClockDeps` lets `read_clock` and `wait_clock_retry` execute `accept_clock_forms` from [`crate::acceptance`] on runtime receipt before invoking `IClockPort::read` or `IClockPort::wait_retry` and check the emitted `ClockTimestampProduct::form` against `AcceptedClockForms::emitted_timestamp_form` without adding non-cohesive metadata methods to `IClockPort` or inspecting encoded payload bytes.
//!   - `ClockPortMemberTable` (`std::collections::BTreeMap<ClockIdentifier, WiredClockMember>`), deterministically mapping each wired `ClockIdentifier` from [`crate::declaration`] to its holder-scoped `WiredClockMember` with zero hash-seed nondeterminism and zero duplicate member slots.
//!     Rationale: because `ClockIdentifier` in [`crate::declaration`] is a closed single-variant enum (`ClockIdentifier::OsClock`, carrying zero test-double variants in production selection), every entry's map key and `WiredClockMember::declaration` identifier (`ClockDeclaration::identifier`) coincide by construction without unreachable key-mismatch branches.
//!   - `CallClockReturn` (`ClockPortReturn`, i.e., `Result<ClockTimestampProduct, ClockError>`), returning either the additive-versioned `ClockTimestampProduct` from [`crate::declaration`] on `CLOCK_TIMESTAMP_OUTPUT_SLOT` or the uniquely owned thread-safe `ClockError` from [`crate::error`] directly with zero per-function return wrapper structs and zero single-use recovery wrappers (`ClockRequestProduct` is public multi-use and `ClockDeclaration::performs_irreversible_effect` is `false`).
//!   - `CallClockFuture<'a>` (`ClockCallFuture<'a>`, i.e., `std::pin::Pin<Box<dyn std::future::Future<Output = CallClockReturn> + Send + 'a>>`), boxing a pinned `Send` future borrowing `CallClockDeps` for `'a` and resolving to `CallClockReturn` (used exclusively by `wait_clock_retry`).
//!   - `ReadClockFn` (`fn(&CallClockDeps, CallClockParams, CallClockPayload) -> CallClockReturn`), naming the trusted four-slot synchronous family-call function-pointer signature for direct time reads.
//!   - `WaitClockRetryFn` (`for<'a> fn(&'a CallClockDeps, CallClockParams, CallClockPayload) -> CallClockFuture<'a>`), naming the trusted four-slot future-returning family-call function-pointer signature for deadlined retry waits.
//! - Trusted four-slot `read_clock` and `wait_clock_retry` input structs (omitting `Default` on every production struct) and primary family entrypoints:
//!   - Collaborator table `CallClockDeps` (`Debug`, omitting `Default` and `Clone`) holding `pub members: ClockPortMemberTable`, carrying only the constructed holder-scoped `WiredClockMember` entries wired by the composition root or concrete test target and never returning a concrete, adapter, or callback upward to callers.
//!   - Admitted stage-selection input `CallClockParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) holding `pub identifier: ClockIdentifier` and `pub plan_params: ClockStagePlanParams` (`required_authority_scope: ClockAuthorityScope` and `requested_form: ClockRequestForm` from [`crate::declaration`]).
//!     Rationale: separates fold-admitted member selection (`identifier`) and stage plan parameters (`plan_params`) from collaborator handles (`CallClockDeps`) and per-run execution context (`CallClockPayload`), matching the uniform family-call `params` boundary across all `*-port` packages.
//!   - Per-run invocation input `CallClockPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `pub idempotency_key: StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] (carrying `IdempotencyScopeKind`, non-zero `32`-byte `correlation_id`, non-zero `64`-byte `stage_identity_digest`, and `issued_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`) and `pub envelope: ClockInvocationEnvelope` (`Fresh(ClockRequestProduct)` or `ResumeByKey`, from [`crate::port`]).
//!   - Direct time-read family call entrypoint `read_clock(deps: &CallClockDeps, params: CallClockParams, payload: CallClockPayload) -> CallClockReturn`, returning synchronously with no future and no deadline for lease and `StageIdempotencyKey` wall-clock issue times, monotonic elapsed ticks, and `XA-06` `τ_soft`/`τ_wallet` freshness evaluations:
//!     - Resolves `params.identifier` in `deps.members`, refusing an unwired identifier fail-closed as `ClockError` (`ClockDisposition::ValueRefusal`, `ClockRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`);
//!     - Refuses `ClockInvocationEnvelope::ResumeByKey` fail-closed on receipt before form acceptance or port invocation as `ClockError` (`ClockDisposition::ValueRefusal`, `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }`) because every `clock-port` member is non-irreversible (`ClockDeclaration::performs_irreversible_effect` returning `false`) with zero durable store custody;
//!     - Refuses any non-read form (`!params.plan_params.requested_form.is_read()`, i.e., `ClockRequestForm::RetryBackoffWait`) fail-closed before calling `accept_clock_forms` or `IClockPort::read` as `ClockError` (`ClockDisposition::ValueRefusal`, `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }`);
//!     - Validates `ClockInvocationEnvelope::Fresh(request_product)` on receipt before decode via `accept_clock_forms` from [`crate::acceptance`], mapping any `ClockCompositionRefusal` to `ClockError` (`ClockDisposition::ValueRefusal`, `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }`) without invoking `wired_member.port.read`;
//!     - Calls `wired_member.port.read(ClockPortParams { plan_params: params.plan_params }, ClockPortPayload { idempotency_key: payload.idempotency_key, envelope: payload.envelope })` synchronously, propagating any `Err(port_error)` intact with unchanged `ClockDisposition` and opaque `MemberSource` downcast fidelity;
//!     - Verifies on `Ok(timestamp_product)` that `timestamp_product.form() == accepted_forms.emitted_timestamp_form` on `CLOCK_TIMESTAMP_OUTPUT_SLOT`, refusing output-form divergence fail-closed with `ClockError` (`ClockDisposition::ValueRefusal`, `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::TimestampOutput }`) and otherwise returning `Ok(timestamp_product)`.
//!   - Retry-wait family call entrypoint `wait_clock_retry<'a>(deps: &'a CallClockDeps, params: CallClockParams, payload: CallClockPayload) -> CallClockFuture<'a>`, returning a cancel-safe `CallClockFuture<'a>` (zero pre-poll mutation when dropped unpolled) for `XA-10` bounded exponential-backoff retry waits:
//!     - Resolves `params.identifier` in `deps.members`, refusing an unwired identifier fail-closed as `ClockError` (`ClockDisposition::ValueRefusal`, `ClockRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`);
//!     - Refuses `ClockInvocationEnvelope::ResumeByKey` fail-closed on receipt before form acceptance or port invocation as `ClockError` (`ClockDisposition::ValueRefusal`, `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }`);
//!     - Refuses any read form (`params.plan_params.requested_form.is_read()`, i.e., `WallClockSample`, `MonotonicSample`, or `FreshnessWindowCheck`) fail-closed before calling `accept_clock_forms` or `IClockPort::wait_retry` as `ClockError` (`ClockDisposition::ValueRefusal`, `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }`);
//!     - Validates `ClockInvocationEnvelope::Fresh(request_product)` on receipt before decode via `accept_clock_forms`, mapping any `ClockCompositionRefusal` to `ClockError` (`ClockDisposition::ValueRefusal`, `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }`) without invoking `wired_member.port.wait_retry`;
//!     - Awaits `wired_member.port.wait_retry(ClockPortParams { plan_params: params.plan_params }, ClockPortPayload { idempotency_key: payload.idempotency_key, envelope: payload.envelope }).await` without blocking async worker threads or holding lock guards across `.await`, propagating any `Err(port_error)` intact;
//!     - Verifies on `Ok(timestamp_product)` that `timestamp_product.form() == accepted_forms.emitted_timestamp_form` on `CLOCK_TIMESTAMP_OUTPUT_SLOT`, refusing output-form divergence fail-closed with `ClockError` (`ClockDisposition::ValueRefusal`, `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::TimestampOutput }`) and otherwise returning `Ok(timestamp_product)`.
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders and standalone function mocks for the production `read_clock` and `wait_clock_retry` surface:
//!   - `WiredClockMemberOverrides` (`Default`, `Debug`, holding `pub declaration: Option<ClockDeclaration>` and omitting `port`) and `build_wired_clock_member(port: ClockPortHandle, overrides: WiredClockMemberOverrides) -> WiredClockMember`, taking handed `port: ClockPortHandle` as a leading parameter ahead of `overrides` and defaulting `declaration` via `build_clock_declaration(Default::default())` from [`crate::declaration`].
//!   - `CallClockDepsOverrides` (fieldless `Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, omitting handed `members`) and `build_call_clock_deps(members: ClockPortMemberTable, _overrides: CallClockDepsOverrides) -> CallClockDeps`, taking handed `members: ClockPortMemberTable` in field order ahead of `_overrides`.
//!     Rationale: `CallClockDeps::members` holds injected `ClockPortHandle` collaborator handles with no constant default, so taking `members` as a handed leading parameter and omitting it from `CallClockDepsOverrides` keeps `clock-port/call` free of any stateless `IClockPort` stub or discarded dummy port argument while preserving strict leaf-to-entry acyclicity below `clock-port/port_substitute`.
//!   - `CallClockParamsOverrides` (`Default`, `Debug`, holding `pub identifier: Option<ClockIdentifier>` and `pub plan_params: Option<ClockStagePlanParams>`) and `build_call_clock_params(overrides: CallClockParamsOverrides) -> CallClockParams`, defaulting `identifier` to `ClockIdentifier::OsClock` and `plan_params` via `build_clock_stage_plan_params(Default::default())` from [`crate::declaration`].
//!   - `CallClockPayloadOverrides` (`Default`, `Debug`, holding `pub idempotency_key: Option<StageIdempotencyKey>` and `pub envelope: Option<ClockInvocationEnvelope>`) and `build_call_clock_payload(overrides: CallClockPayloadOverrides) -> CallClockPayload`, defaulting `idempotency_key` via `build_stage_idempotency_key(Default::default())` from [`boundary_wrappers::idempotency_primitives`] and `envelope` to `ClockInvocationEnvelope::Fresh(build_clock_request_product(Default::default()))` via [`crate::declaration`] so built default `(CallClockParams, CallClockPayload)` pairs agree on `requested_form` and pass `accept_clock_forms`.
//!   - Production-typed standalone function mocks `mock_read_clock(_deps: &CallClockDeps, _params: CallClockParams, _payload: CallClockPayload) -> CallClockReturn` (satisfying `ReadClockFn` with zero extra parameters and returning `Ok(build_clock_timestamp_product(Default::default()))`) and `mock_wait_clock_retry<'a>(_deps: &'a CallClockDeps, _params: CallClockParams, _payload: CallClockPayload) -> CallClockFuture<'a>` (satisfying `WaitClockRetryFn` with zero extra parameters and resolving via `Box::pin(std::future::ready(Ok(...)))` with a `RetryWindowCompleted` product).
//! - `#[cfg(any(test, feature = "test-support"))]` reusable four-slot producer and consumer contract test runners and builders (returning typed `Result` outcomes inside named sendable futures with zero `panic!`, `unwrap`, or `expect`):
//!   - Contract-runner constants `DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM` (`std::num::NonZeroUsize::MIN.saturating_add(15)`, `16` seeded interior samples per accepted form in addition to boundary extremes and persisted regression fixtures, making vacuous zero-sample contract runs unrepresentable without `unwrap` or `expect`) and `DEFAULT_CLOCK_CONTRACT_SEED` (`0x434C_4F43_4B5F_5631_u64`).
//!   - Uniquely owned thread-safe contract-violation error `ClockContractViolation` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`), declaring closed variants sharing zero leading prefix word and zero trailing suffix word (diagnostics-only `Display` rendering closed identifiers via `name()` and `std::error::Error::source` exposing the underlying `refusal`, `error`, `decode_error`, or `key_error` where present):
//!     - `UnwiredTargetIdentifier { identifier: ClockIdentifier }` — target `identifier` is absent from `call_deps.members`;
//!     - `AcceptanceRejectedDeclaredForm { refusal: ClockCompositionRefusal }` — `accept_clock_forms` rejected a form listed in `declaration.accepted_request_forms()`;
//!     - `ProducerInvocationErrored { form: ClockRequestForm, error: ClockError }` — valid generated `ClockRequestProduct` under an accepted `ClockRequestForm` returned `Err(error)` from `read_clock` (for `is_read()` forms) or `wait_clock_retry` (for `RetryBackoffWait`);
//!     - `EmittedReceiptDecodeFailed { expected_form: ClockTimestampForm, decode_error: ClockDeclarationError }` — emitted `ClockTimestampProduct` failed `ClockTimestampProduct::decode_receipt(expected_form)` conformance verification;
//!     - `UnacceptedDescriptorPermitted { attempted_form: ClockRequestForm }` — unaccepted `ClockRequestForm` variant, undeclared `FreshnessWindowBounds` or `RetryBackoffBounds` profile, stage-plan versus input-product form divergence, or cross-method dispatch (`RetryBackoffWait` sent to `read_clock`/`IClockPort::read`, or an `is_read()` form sent to `wait_clock_retry`/`IClockPort::wait_retry`) failed to refuse fail-closed with `ClockDisposition::ValueRefusal` and `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }`;
//!     - `AuthorityWideningAllowed { requested_scope: ClockAuthorityScope }` — stage plan requesting `ClockAuthorityScope` exceeding `declaration.granted_authority_scope()` failed to refuse fail-closed across `accept_clock_forms`, `read_clock`/`wait_clock_retry`, or direct `IClockPort::read`/`IClockPort::wait_retry`;
//!     - `ResumeEnvelopeNotRejected` — `ClockInvocationEnvelope::ResumeByKey` failed to refuse fail-closed with `ClockDisposition::ValueRefusal` and `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }` across `read_clock`/`wait_clock_retry` or direct `IClockPort::read`/`IClockPort::wait_retry`;
//!     - `BoundaryExtremeViolated { checked_form: ClockRequestForm }` — declared descriptor or payload boundary extreme failed acceptance at the exact declared bound or failed to refuse just outside the declared bound;
//!     - `MalformedPayloadMisclassified { accepted_form: ClockRequestForm, actual_outcome_disposition: Option<ClockDisposition> }` — corrupt `ClockRequestProduct` under an accepted outer `ClockRequestForm` failed to return `Err(ClockError)` with `ClockDisposition::ValueRefusal` and `error.member_source().is_some()`;
//!     - `IdempotencyPrimitives { key_error: IdempotencyPrimitiveError }` — per-sample child `StageIdempotencyKey` derivation (`StageIdempotencyKey::derive_child` from [`boundary_wrappers::idempotency_primitives`]) returned `Err(key_error)`;
//!     - `SampleCounterOverflow` — checked `usize::checked_add` sample accounting overflowed `usize::MAX`.
//!   - Four-slot producer-contract runner `run_clock_producer_contract<'a>(deps: &'a ClockProducerContractDeps, params: ClockProducerContractParams, payload: ClockProducerContractPayload) -> ClockProducerContractFuture<'a>` (`ClockProducerContractReturn` = `Result<ClockProducerContractReport, ClockContractViolation>`, `ClockProducerContractFuture<'a>` = `std::pin::Pin<Box<dyn std::future::Future<Output = ClockProducerContractReturn> + Send + 'a>>`, `RunClockProducerContractFn` = `for<'a> fn(&'a ClockProducerContractDeps, ClockProducerContractParams, ClockProducerContractPayload) -> ClockProducerContractFuture<'a>`):
//!     - `ClockProducerContractDeps` (`Debug`, holding `pub call_deps: CallClockDeps`), `ClockProducerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, holding `pub identifier: ClockIdentifier`, `pub sample_count_per_form: std::num::NonZeroUsize`, and `pub deterministic_seed: u64`), `ClockProducerContractPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, holding `pub base_idempotency_key: StageIdempotencyKey`), and `ClockProducerContractReport` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, holding `pub verified_member: ClockIdentifier`, `pub verified_form_count: usize`, and `pub verified_sample_count: usize`).
//!     - Iterates every `accepted_form` in the target member's `ClockDeclaration::accepted_request_forms()`, computes `AcceptedClockForms` via `accept_clock_forms`, generates multi-sample `ClockRequestProduct` instances via `generate_valid_clock_request_products` from [`crate::declaration`] (replaying persisted minimal-failing-case regression fixtures ahead of boundary extremes and seeded interior samples), dispatches `is_read()` forms through `read_clock` and `RetryBackoffWait` through `wait_clock_retry` under derived per-sample `StageIdempotencyKey`s (`StageIdempotencyKey::derive_child`), and verifies every returned `ClockTimestampProduct` matches `accepted_forms.emitted_timestamp_form` and passes `ClockTimestampProduct::decode_receipt(accepted_forms.emitted_timestamp_form)` with checked `usize::checked_add` sample accounting.
//!   - Four-slot consumer-contract runner `run_clock_consumer_contract<'a>(deps: &'a ClockConsumerContractDeps, params: ClockConsumerContractParams, payload: ClockConsumerContractPayload) -> ClockConsumerContractFuture<'a>` (`ClockConsumerContractReturn` = `Result<ClockConsumerContractReport, ClockContractViolation>`, `ClockConsumerContractFuture<'a>` = `std::pin::Pin<Box<dyn std::future::Future<Output = ClockConsumerContractReturn> + Send + 'a>>`, `RunClockConsumerContractFn` = `for<'a> fn(&'a ClockConsumerContractDeps, ClockConsumerContractParams, ClockConsumerContractPayload) -> ClockConsumerContractFuture<'a>`):
//!     - `ClockConsumerContractDeps` (`Debug`, holding `pub call_deps: CallClockDeps`), `ClockConsumerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, holding `pub identifier: ClockIdentifier`, `pub sample_count_per_form: std::num::NonZeroUsize`, and `pub deterministic_seed: u64`), `ClockConsumerContractPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, holding `pub base_idempotency_key: StageIdempotencyKey`), and `ClockConsumerContractReport` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, holding `pub verified_member: ClockIdentifier`, `pub accepted_sample_count: usize`, `pub refused_descriptor_count: usize`, `pub boundary_case_count: usize`, and `pub malformed_refusal_count: usize`).
//!     - Verifies across `accept_clock_forms`, `read_clock`/`wait_clock_retry`, and direct `IClockPort::read`/`IClockPort::wait_retry` that:
//!       - every accepted `is_read()` `ClockRequestForm` succeeds over valid `generate_valid_clock_request_products` instances through `read_clock` and `IClockPort::read`, every accepted `RetryBackoffWait` succeeds through `wait_clock_retry` and `IClockPort::wait_retry`, and every output decodes cleanly via `ClockTimestampProduct::decode_receipt`;
//!       - cross-method dispatch (`RetryBackoffWait` sent to `read_clock`/`IClockPort::read`, and `is_read()` forms sent to `wait_clock_retry`/`IClockPort::wait_retry`), every unaccepted `ClockRequestForm` variant, undeclared `FreshnessWindowBounds` or `RetryBackoffBounds` profile, widened `ClockAuthorityScope`, stage-plan versus input-product form divergence, and `ClockInvocationEnvelope::ResumeByKey` are refused fail-closed before decode with `ClockDisposition::ValueRefusal` and `ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput }`;
//!       - for each accepted descriptor variant, acceptance holds at every declared descriptor and payload bound (`MIN_FRESHNESS_WINDOW_MILLIS`, `MAX_REPRESENTABLE_CLOCK_MILLIS`, `stricter_local_cap_millis` floors and declared-window caps, `MIN_WALL_CLOCK_UNIX_MILLIS` anchors, `MIN_RETRY_DELAY_MILLIS`, `MAX_RETRY_CEILING_MILLIS`, `MAX_RETRY_ATTEMPTS`, and exact `V1` frame lengths) and refusal holds just outside every declared bound (via `FreshnessWindowBounds::try_new`, `RetryBackoffBounds::try_new`, `ClockRequestProduct::encode`, and `wrap_raw_clock_request_encoding_for_test` from [`crate::declaration`]);
//!       - every corrupt product emitted by `generate_malformed_clock_request_products` under each accepted `ClockRequestForm` fails closed with `ClockDisposition::ValueRefusal` and `error.member_source().is_some()` (with zero single-use recovery wrappers on public multi-use `ClockRequestProduct`).
//!   - `Option`-override builders for all producer- and consumer-contract structs (`ClockContractViolation` is an enum and takes no builder):
//!     - `ClockProducerContractDepsOverrides` (fieldless `Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, omitting handed `call_deps`) and `build_clock_producer_contract_deps(call_deps: CallClockDeps, _overrides: ClockProducerContractDepsOverrides) -> ClockProducerContractDeps` (taking handed `call_deps: CallClockDeps` in field order ahead of `_overrides`);
//!     - `ClockProducerContractParamsOverrides` (`Default`, `Debug`), `build_clock_producer_contract_params(overrides: ClockProducerContractParamsOverrides) -> ClockProducerContractParams`, `ClockProducerContractPayloadOverrides` (`Default`, `Debug`), `build_clock_producer_contract_payload(overrides: ClockProducerContractPayloadOverrides) -> ClockProducerContractPayload`, `ClockProducerContractReportOverrides` (`Default`, `Debug`), and `build_clock_producer_contract_report(overrides: ClockProducerContractReportOverrides) -> ClockProducerContractReport`;
//!     - `ClockConsumerContractDepsOverrides` (fieldless `Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, omitting handed `call_deps`) and `build_clock_consumer_contract_deps(call_deps: CallClockDeps, _overrides: ClockConsumerContractDepsOverrides) -> ClockConsumerContractDeps` (taking handed `call_deps: CallClockDeps` in field order ahead of `_overrides`);
//!     - `ClockConsumerContractParamsOverrides` (`Default`, `Debug`), `build_clock_consumer_contract_params(overrides: ClockConsumerContractParamsOverrides) -> ClockConsumerContractParams`, `ClockConsumerContractPayloadOverrides` (`Default`, `Debug`), `build_clock_consumer_contract_payload(overrides: ClockConsumerContractPayloadOverrides) -> ClockConsumerContractPayload`, `ClockConsumerContractReportOverrides` (`Default`, `Debug`), and `build_clock_consumer_contract_report(overrides: ClockConsumerContractReportOverrides) -> ClockConsumerContractReport`.
//!
//! Requirements:
//! - `XA-06@v3`
//! - `XA-10@v3`
//!
//! Branches (`read_clock`):
//! - `BRANCH-READ-CLOCK-UNSELECTED-IDENTIFIER`: Condition: `deps.members.get(&params.identifier)` returns `None`.
//!   Decision: refuses dispatch to an unwired `ClockIdentifier` fail-closed before inspecting `payload.envelope`, running `accept_clock_forms`, or invoking any port handle.
//!   Dependency: `std::collections::BTreeMap::get` and `ClockError::new`. Outcome: synchronously returns `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier { identifier: params.identifier })`.
//! - `BRANCH-READ-CLOCK-RESUME-BY-KEY-REFUSED`: Condition: `deps.members.get(&params.identifier)` returns `Some(wired_member)` and `payload.envelope` matches `ClockInvocationEnvelope::ResumeByKey` (with `wired_member.declaration.performs_irreversible_effect()` equal to `false`).
//!   Decision: exhaustive `match` on `payload.envelope` refuses key-only store-custody resume on non-irreversible `clock-port` fail-closed on receipt before calling `accept_clock_forms` or `wired_member.port.read`.
//!   Dependency: `std::collections::BTreeMap::get`, `ClockDeclaration::performs_irreversible_effect`, and `ClockError::new`. Outcome: synchronously returns `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-READ-CLOCK-WAIT-FORM-REFUSED`: Condition: `deps.members.get(&params.identifier)` returns `Some(wired_member)`, `payload.envelope` matches `ClockInvocationEnvelope::Fresh(_)`, and `!params.plan_params.requested_form.is_read()` (i.e., `ClockRequestForm::RetryBackoffWait`).
//!   Decision: refuses deadlined retry-wait forms on the direct synchronous time-read entrypoint fail-closed before calling `accept_clock_forms` or `wired_member.port.read`.
//!   Dependency: `std::collections::BTreeMap::get`, `ClockRequestForm::is_read`, and `ClockError::new`. Outcome: synchronously returns `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-READ-CLOCK-INPUT-FORM-REFUSED`: Condition: `deps.members.get(&params.identifier)` returns `Some(wired_member)`, `payload.envelope` matches `ClockInvocationEnvelope::Fresh(request_product)`, `params.plan_params.requested_form.is_read()` holds, and `accept_clock_forms` returns `Err(composition_refusal)`.
//!   Decision: maps `composition_refusal` on `CLOCK_REQUEST_INPUT_SLOT` into `ClockProductSlot::RequestInput` and refuses the invocation fail-closed on receipt ahead of product byte decoding without invoking `wired_member.port.read`.
//!   Dependency: `std::collections::BTreeMap::get`, `ClockRequestForm::is_read`, `ClockRequestProduct::form`, `accept_clock_forms`, `ClockCompositionRefusal::refused_slot`, and `ClockError::new`. Outcome: synchronously returns `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-READ-CLOCK-PORT-ERROR-PROPAGATED`: Condition: `deps.members.get(&params.identifier)` returns `Some(wired_member)`, `payload.envelope` matches `ClockInvocationEnvelope::Fresh(request_product)`, `params.plan_params.requested_form.is_read()` and `accept_clock_forms` succeed, and `wired_member.port.read(...)` returns `Err(port_error)`.
//!   Decision: surfaces `port_error` intact with unchanged `ClockDisposition`, `ClockRefusalDetail`, and opaque `MemberSource` downcast fidelity without wrapping, stringifying, or altering it.
//!   Dependency: `std::collections::BTreeMap::get`, `ClockRequestForm::is_read`, `ClockRequestProduct::form`, `accept_clock_forms`, and `IClockPort::read`. Outcome: synchronously returns `Err(port_error)` unchanged.
//! - `BRANCH-READ-CLOCK-OUTPUT-FORM-REFUSED`: Condition: `accept_clock_forms` returns `Ok(accepted_forms)` and `wired_member.port.read(...)` returns `Ok(timestamp_product)` whose `timestamp_product.form() != accepted_forms.emitted_timestamp_form`.
//!   Decision: refuses output-slot form divergence on `CLOCK_TIMESTAMP_OUTPUT_SLOT` (`ClockProductSlot::TimestampOutput`) fail-closed ahead of downstream consumer receipt decoding.
//!   Dependency: `accept_clock_forms`, `IClockPort::read`, `ClockTimestampProduct::form`, `PartialEq::ne`, and `ClockError::new`. Outcome: synchronously returns `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::TimestampOutput })`.
//! - `BRANCH-READ-CLOCK-SUCCESS`: Condition: `accept_clock_forms` returns `Ok(accepted_forms)` and `wired_member.port.read(...)` returns `Ok(timestamp_product)` satisfying `timestamp_product.form() == accepted_forms.emitted_timestamp_form`.
//!   Decision: confirms emitted `CLOCK_TIMESTAMP_OUTPUT_SLOT` form agreement against `accepted_forms.emitted_timestamp_form` synchronously with zero telemetry reporting.
//!   Dependency: `accept_clock_forms`, `IClockPort::read`, `ClockTimestampProduct::form`, and `PartialEq::eq`. Outcome: synchronously returns `Ok(timestamp_product)` carrying `accepted_forms.emitted_timestamp_form`.
//!
//! Branches (`wait_clock_retry`):
//! - `BRANCH-WAIT-CLOCK-RETRY-UNSELECTED-IDENTIFIER`: Condition: `deps.members.get(&params.identifier)` returns `None` when the returned `CallClockFuture` is polled.
//!   Decision: refuses dispatch to an unwired `ClockIdentifier` fail-closed before inspecting `payload.envelope`, running `accept_clock_forms`, or invoking any port handle (with zero pre-poll mutation if dropped unpolled).
//!   Dependency: `std::collections::BTreeMap::get` and `ClockError::new`. Outcome: returns `CallClockFuture` resolving to `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier { identifier: params.identifier })`.
//! - `BRANCH-WAIT-CLOCK-RETRY-RESUME-BY-KEY-REFUSED`: Condition: `deps.members.get(&params.identifier)` returns `Some(wired_member)` and `payload.envelope` matches `ClockInvocationEnvelope::ResumeByKey` (with `wired_member.declaration.performs_irreversible_effect()` equal to `false`).
//!   Decision: exhaustive `match` on `payload.envelope` refuses key-only store-custody resume on non-irreversible `clock-port` fail-closed on receipt before calling `accept_clock_forms` or `wired_member.port.wait_retry`.
//!   Dependency: `std::collections::BTreeMap::get`, `ClockDeclaration::performs_irreversible_effect`, and `ClockError::new`. Outcome: returns `CallClockFuture` resolving to `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-WAIT-CLOCK-RETRY-READ-FORM-REFUSED`: Condition: `deps.members.get(&params.identifier)` returns `Some(wired_member)`, `payload.envelope` matches `ClockInvocationEnvelope::Fresh(_)`, and `params.plan_params.requested_form.is_read()` holds (`WallClockSample`, `MonotonicSample`, or `FreshnessWindowCheck`).
//!   Decision: refuses direct time-read forms on the deadlined retry-wait entrypoint fail-closed before calling `accept_clock_forms` or `wired_member.port.wait_retry`.
//!   Dependency: `std::collections::BTreeMap::get`, `ClockRequestForm::is_read`, and `ClockError::new`. Outcome: returns `CallClockFuture` resolving to `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-WAIT-CLOCK-RETRY-INPUT-FORM-REFUSED`: Condition: `deps.members.get(&params.identifier)` returns `Some(wired_member)`, `payload.envelope` matches `ClockInvocationEnvelope::Fresh(request_product)`, `!params.plan_params.requested_form.is_read()` holds, and `accept_clock_forms` returns `Err(composition_refusal)`.
//!   Decision: maps `composition_refusal` on `CLOCK_REQUEST_INPUT_SLOT` into `ClockProductSlot::RequestInput` and refuses the invocation fail-closed on receipt ahead of product byte decoding without invoking `wired_member.port.wait_retry`.
//!   Dependency: `std::collections::BTreeMap::get`, `ClockRequestForm::is_read`, `ClockRequestProduct::form`, `accept_clock_forms`, `ClockCompositionRefusal::refused_slot`, and `ClockError::new`. Outcome: returns `CallClockFuture` resolving to `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::RequestInput })`.
//! - `BRANCH-WAIT-CLOCK-RETRY-PORT-ERROR-PROPAGATED`: Condition: `accept_clock_forms` returns `Ok(accepted_forms)` for `RetryBackoffWait` and `wired_member.port.wait_retry(...).await` returns `Err(port_error)`.
//!   Decision: surfaces `port_error` intact with unchanged `ClockDisposition`, `ClockRefusalDetail`, and opaque `MemberSource` downcast fidelity without wrapping, stringifying, or altering it.
//!   Dependency: `accept_clock_forms` and `IClockPort::wait_retry`. Outcome: returns `CallClockFuture` resolving to `Err(port_error)` unchanged.
//! - `BRANCH-WAIT-CLOCK-RETRY-OUTPUT-FORM-REFUSED`: Condition: `accept_clock_forms` returns `Ok(accepted_forms)` and `wired_member.port.wait_retry(...).await` returns `Ok(timestamp_product)` whose `timestamp_product.form() != accepted_forms.emitted_timestamp_form`.
//!   Decision: refuses output-slot form divergence on `CLOCK_TIMESTAMP_OUTPUT_SLOT` (`ClockProductSlot::TimestampOutput`) fail-closed ahead of downstream consumer receipt decoding.
//!   Dependency: `accept_clock_forms`, `IClockPort::wait_retry`, `ClockTimestampProduct::form`, `PartialEq::ne`, and `ClockError::new`. Outcome: returns `CallClockFuture` resolving to `Err(ClockError)` constructed with `ClockDisposition::ValueRefusal` and `ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal { expected_slot: ClockProductSlot::TimestampOutput })`.
//! - `BRANCH-WAIT-CLOCK-RETRY-SUCCESS`: Condition: `accept_clock_forms` returns `Ok(accepted_forms)` and `wired_member.port.wait_retry(...).await` returns `Ok(timestamp_product)` satisfying `timestamp_product.form() == accepted_forms.emitted_timestamp_form`.
//!   Decision: confirms emitted `CLOCK_TIMESTAMP_OUTPUT_SLOT` form agreement against `accepted_forms.emitted_timestamp_form` without holding any lock guard or `RefCell` borrow across `.await` and with zero telemetry reporting.
//!   Dependency: `accept_clock_forms`, `IClockPort::wait_retry`, `ClockTimestampProduct::form`, and `PartialEq::eq`. Outcome: returns `CallClockFuture` resolving to `Ok(timestamp_product)` carrying `accepted_forms.emitted_timestamp_form`.
//!
//! Branches (`WiredClockMember::fmt` for `std::fmt::Debug`):
//! - `BRANCH-WIRED-CLOCK-MEMBER-DEBUG`: Condition: `WiredClockMember` formatted via `std::fmt::Debug`.
//!   Decision: formats secret-free diagnostics-only struct representation exposing `self.declaration` and eliding the opaque `dyn IClockPort` trait object via `DebugStruct::finish_non_exhaustive` (never admitted, compared, keyed, or persisted at boundaries).
//!   Dependency: `std::fmt::Formatter::debug_struct`, `std::fmt::DebugStruct::field`, and `std::fmt::DebugStruct::finish_non_exhaustive`. Outcome: writes the diagnostic struct summary and returns `std::fmt::Result`.

#[cfg(any(test, feature = "test-support"))]
mod consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod consumer_contract_cases;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod producer_contract;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contract_types;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_refusals_and_propagation;

use std::fmt;

use crate::acceptance::{
    AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload, accept_clock_forms,
};
use crate::declaration::CLOCK_TIMESTAMP_OUTPUT_SLOT;
#[cfg(any(test, feature = "test-support"))]
use crate::declaration::{ClockRequestForm, ClockTimestampForm};
use crate::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use crate::port::{ClockInvocationEnvelope, ClockPortParams, ClockPortPayload};

#[cfg(any(test, feature = "test-support"))]
pub use self::consumer_contract::run_clock_consumer_contract;
pub use self::interface::{
    CallClockDeps, CallClockFuture, CallClockParams, CallClockPayload, CallClockReturn,
    ClockPortHandle, ClockPortMemberTable, ReadClockFn, WaitClockRetryFn, WiredClockMember,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    ClockConsumerContractDeps, ClockConsumerContractFuture, ClockConsumerContractParams,
    ClockConsumerContractPayload, ClockConsumerContractReport, ClockConsumerContractReturn,
    ClockContractViolation, ClockProducerContractDeps, ClockProducerContractFuture,
    ClockProducerContractParams, ClockProducerContractPayload, ClockProducerContractReport,
    ClockProducerContractReturn, DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM,
    DEFAULT_CLOCK_CONTRACT_SEED, RunClockConsumerContractFn, RunClockProducerContractFn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CallClockDepsOverrides, CallClockParamsOverrides, CallClockPayloadOverrides,
    ClockConsumerContractDepsOverrides, ClockConsumerContractParamsOverrides,
    ClockConsumerContractPayloadOverrides, ClockConsumerContractReportOverrides,
    ClockProducerContractDepsOverrides, ClockProducerContractParamsOverrides,
    ClockProducerContractPayloadOverrides, ClockProducerContractReportOverrides,
    WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
    build_call_clock_payload, build_clock_consumer_contract_deps,
    build_clock_consumer_contract_params, build_clock_consumer_contract_payload,
    build_clock_consumer_contract_report, build_clock_producer_contract_deps,
    build_clock_producer_contract_params, build_clock_producer_contract_payload,
    build_clock_producer_contract_report, build_wired_clock_member, mock_read_clock,
    mock_wait_clock_retry,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::producer_contract::run_clock_producer_contract;

impl fmt::Debug for WiredClockMember {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WiredClockMember")
            .field("declaration", &self.declaration)
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "test-support"))]
fn format_request_form_descriptor(form: ClockRequestForm) -> String {
    let operation_name = form.operation_kind().name();
    match form {
        ClockRequestForm::WallClockSample | ClockRequestForm::MonotonicSample => {
            operation_name.to_owned()
        }
        ClockRequestForm::FreshnessWindowCheck(bounds) => {
            match bounds.stricter_local_cap_millis() {
                Some(local_cap_millis) => format!(
                    "{operation_name}(declared_window_millis={},stricter_local_cap_millis={local_cap_millis})",
                    bounds.declared_window_millis()
                ),
                None => format!(
                    "{operation_name}(declared_window_millis={},stricter_local_cap_millis=none)",
                    bounds.declared_window_millis()
                ),
            }
        }
        ClockRequestForm::RetryBackoffWait(bounds) => format!(
            "{operation_name}(base_delay_millis={},max_ceiling_millis={},max_attempts={})",
            bounds.base_delay_millis(),
            bounds.max_ceiling_millis(),
            bounds.max_attempts()
        ),
    }
}

#[cfg(any(test, feature = "test-support"))]
fn format_timestamp_form_descriptor(form: ClockTimestampForm) -> String {
    match form {
        ClockTimestampForm::WallClock => "wall_clock".to_owned(),
        ClockTimestampForm::Monotonic => "monotonic".to_owned(),
        ClockTimestampForm::FreshnessEvaluated(bounds) => {
            match bounds.stricter_local_cap_millis() {
                Some(local_cap_millis) => format!(
                    "freshness_evaluated(declared_window_millis={},stricter_local_cap_millis={local_cap_millis})",
                    bounds.declared_window_millis()
                ),
                None => format!(
                    "freshness_evaluated(declared_window_millis={},stricter_local_cap_millis=none)",
                    bounds.declared_window_millis()
                ),
            }
        }
        ClockTimestampForm::RetryWindowCompleted(bounds) => format!(
            "retry_window_completed(base_delay_millis={},max_ceiling_millis={},max_attempts={})",
            bounds.base_delay_millis(),
            bounds.max_ceiling_millis(),
            bounds.max_attempts()
        ),
    }
}

fn receipt_form_refusal(expected_slot: ClockProductSlot) -> ClockError {
    ClockError::new(ClockErrorConstructorParams {
        disposition: ClockDisposition::ValueRefusal,
        cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
            expected_slot,
        }),
    })
}

/// Dispatches one direct synchronous no-deadline `clock-port` time read (`WallClockSample`, `MonotonicSample`, or `FreshnessWindowCheck`) after fail-closed receipt verification with zero telemetry reporting.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, BRANCH-READ-CLOCK-SUCCESS, BRANCH-READ-CLOCK-RESUME-BY-KEY-REFUSED
/// // Contract: read_clock dispatches an admitted Fresh WallClockSample invocation synchronously through the wired OsClock member and refuses ResumeByKey fail-closed on ClockProductSlot::RequestInput before port invocation.
/// // Arrange: a unit-struct IClockPort wired via build_wired_clock_member and build_call_clock_deps, default WallClockSample CallClockParams, a matching Fresh CallClockPayload, and a ResumeByKey CallClockPayload.
/// // Act: invoke read_clock synchronously for both payloads.
/// // Assert: Fresh returns Ok(ClockTimestampProduct) decoding to WallClock { unix_millis: 1_700_000_005_000 }, and ResumeByKey returns Err(ClockError) equal to ValueRefusal ReceiptFormRefusal(RequestInput) with refusal_detail() matching RequestInput and member_source() None.
/// # #[cfg(feature = "test-support")]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use std::collections::BTreeMap;
/// use std::future::ready;
/// use clock_port::call::{
///     CallClockDepsOverrides, CallClockParamsOverrides, CallClockPayloadOverrides,
///     WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
///     build_call_clock_payload, build_wired_clock_member, read_clock,
/// };
/// use clock_port::declaration::{
///     ClockIdentifier, ClockTimestampForm, ClockTimestampProductOverrides, ClockTimestampView,
///     build_clock_timestamp_product,
/// };
/// use clock_port::error::{
///     ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides, ClockProductSlot,
///     ClockRefusalDetail, build_clock_error,
/// };
/// use clock_port::port::{
///     ClockCallFuture, ClockInvocationEnvelope, ClockPortParams, ClockPortPayload,
///     ClockPortReturn, IClockPort,
/// };
///
/// struct WallSamplePort;
///
/// impl IClockPort for WallSamplePort {
///     fn read(&self, _params: ClockPortParams, _payload: ClockPortPayload) -> ClockPortReturn {
///         Ok(build_clock_timestamp_product(
///             ClockTimestampProductOverrides::default(),
///         ))
///     }
///
///     fn wait_retry<'a>(
///         &'a self,
///         _params: ClockPortParams,
///         _payload: ClockPortPayload,
///     ) -> ClockCallFuture<'a> {
///         Box::pin(ready(Err(build_clock_error(
///             ClockErrorConstructorParamsOverrides::default(),
///         ))))
///     }
/// }
///
/// // Arrange
/// let deps = build_call_clock_deps(
///     BTreeMap::from([(
///         ClockIdentifier::OsClock,
///         build_wired_clock_member(
///             Box::new(WallSamplePort),
///             WiredClockMemberOverrides::default(),
///         ),
///     )]),
///     CallClockDepsOverrides::default(),
/// );
/// let params = build_call_clock_params(CallClockParamsOverrides::default());
/// let fresh_payload = build_call_clock_payload(CallClockPayloadOverrides::default());
/// let resume_payload = build_call_clock_payload(CallClockPayloadOverrides {
///     idempotency_key: None,
///     envelope: Some(ClockInvocationEnvelope::ResumeByKey),
/// });
///
/// // Act
/// let emitted = read_clock(&deps, params, fresh_payload)?;
/// let resume_outcome = read_clock(&deps, params, resume_payload);
///
/// // Assert
/// assert_eq!(
///     emitted.decode_receipt(ClockTimestampForm::WallClock)?,
///     ClockTimestampView::WallClock {
///         unix_millis: 1_700_000_005_000_u64,
///     }
/// );
/// let expected_detail = ClockRefusalDetail::ReceiptFormRefusal {
///     expected_slot: ClockProductSlot::RequestInput,
/// };
/// let expected_error = build_clock_error(ClockErrorConstructorParamsOverrides {
///     disposition: Some(ClockDisposition::ValueRefusal),
///     cause: Some(ClockErrorCause::RefusalDetail(expected_detail.clone())),
/// });
/// let actual_error = match resume_outcome {
///     Err(err) => err,
///     Ok(_) => panic!("expected ResumeByKey refusal"),
/// };
/// assert_eq!(actual_error, expected_error);
/// assert_eq!(actual_error.refusal_detail(), Some(&expected_detail));
/// assert!(actual_error.member_source().is_none());
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "test-support"))]
/// # fn main() {}
/// ```
pub fn read_clock(
    deps: &CallClockDeps,
    params: CallClockParams,
    payload: CallClockPayload,
) -> CallClockReturn {
    let Some(wired_member) = deps.members.get(&params.identifier) else {
        return Err(ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier {
                identifier: params.identifier,
            }),
        }));
    };

    let request_product = match payload.envelope {
        ClockInvocationEnvelope::ResumeByKey => {
            let expected_slot = if wired_member.declaration.performs_irreversible_effect() {
                ClockProductSlot::TimestampOutput
            } else {
                ClockProductSlot::RequestInput
            };
            return Err(receipt_form_refusal(expected_slot));
        }
        ClockInvocationEnvelope::Fresh(product) => product,
    };

    if !params.plan_params.requested_form.is_read() {
        return Err(receipt_form_refusal(ClockProductSlot::RequestInput));
    }

    let accept_deps = AcceptClockFormsDeps {};
    let accepted_forms = match accept_clock_forms(
        &accept_deps,
        AcceptClockFormsParams {
            declaration: wired_member.declaration.clone(),
            plan_params: params.plan_params,
        },
        AcceptClockFormsPayload {
            request_form: request_product.form(),
        },
    ) {
        Ok(accepted) => accepted,
        Err(composition_refusal) => {
            let expected_slot = if composition_refusal.refused_slot() == CLOCK_TIMESTAMP_OUTPUT_SLOT
            {
                ClockProductSlot::TimestampOutput
            } else {
                ClockProductSlot::RequestInput
            };
            return Err(receipt_form_refusal(expected_slot));
        }
    };

    let timestamp_product = wired_member.port.read(
        ClockPortParams {
            plan_params: params.plan_params,
        },
        ClockPortPayload {
            idempotency_key: payload.idempotency_key,
            envelope: ClockInvocationEnvelope::Fresh(request_product),
        },
    )?;

    if timestamp_product.form() != accepted_forms.emitted_timestamp_form {
        return Err(receipt_form_refusal(ClockProductSlot::TimestampOutput));
    }

    Ok(timestamp_product)
}

/// Dispatches one cancel-safe, deadline-bounded `XA-10` retry-backoff wait (`RetryBackoffWait`) after fail-closed receipt verification with zero pre-poll mutation and zero telemetry reporting.
///
/// # Examples
///
/// ```
/// // Covers: XA-10@v3, BRANCH-WAIT-CLOCK-RETRY-SUCCESS, BRANCH-WAIT-CLOCK-RETRY-READ-FORM-REFUSED
/// // Contract: wait_clock_retry dispatches an admitted Fresh RetryBackoffWait invocation through the wired OsClock member and refuses direct time-read forms fail-closed on ClockProductSlot::RequestInput before port invocation.
/// // Arrange: a unit-struct IClockPort wired via build_wired_clock_member and build_call_clock_deps under MonotonicReadAndWait, matching RetryBackoffWait CallClockParams/CallClockPayload, and a WallClockSample CallClockParams/CallClockPayload.
/// // Act: invoke wait_clock_retry for both pairs and poll each CallClockFuture with Waker::noop().
/// // Assert: RetryBackoffWait resolves to Ok(ClockTimestampProduct) carrying RetryWindowCompleted, and WallClockSample resolves to Err(ClockError) equal to ValueRefusal ReceiptFormRefusal(RequestInput).
/// # #[cfg(feature = "test-support")]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::ready;
/// use std::task::{Context, Poll, Waker};
/// use clock_port::call::{
///     CallClockDepsOverrides, CallClockParamsOverrides, CallClockPayloadOverrides,
///     WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
///     build_call_clock_payload, build_wired_clock_member, wait_clock_retry,
/// };
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
///     ClockRequestProductOverrides, ClockStagePlanParamsOverrides, ClockTimestampForm,
///     ClockTimestampProductOverrides, RetryBackoffBoundsOverrides, build_clock_declaration,
///     build_clock_request_product, build_clock_stage_plan_params, build_clock_timestamp_product,
///     build_retry_backoff_bounds,
/// };
/// use clock_port::error::{
///     ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides, ClockProductSlot,
///     ClockRefusalDetail, build_clock_error,
/// };
/// use clock_port::port::{
///     ClockCallFuture, ClockInvocationEnvelope, ClockPortParams, ClockPortPayload,
///     ClockPortReturn, IClockPort,
/// };
///
/// struct RetryWaitPort;
///
/// impl IClockPort for RetryWaitPort {
///     fn read(&self, _params: ClockPortParams, _payload: ClockPortPayload) -> ClockPortReturn {
///         Err(build_clock_error(ClockErrorConstructorParamsOverrides::default()))
///     }
///
///     fn wait_retry<'a>(
///         &'a self,
///         params: ClockPortParams,
///         _payload: ClockPortPayload,
///     ) -> ClockCallFuture<'a> {
///         let out_form = params.plan_params.requested_form.expected_output_form();
///         Box::pin(ready(Ok(build_clock_timestamp_product(
///             ClockTimestampProductOverrides {
///                 form: Some(out_form),
///                 view: None,
///             },
///         ))))
///     }
/// }
///
/// // Arrange
/// let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
/// let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
/// let declaration = build_clock_declaration(ClockDeclarationOverrides {
///     identifier: Some(ClockIdentifier::OsClock),
///     granted_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
///     accepted_request_forms: Some(BTreeSet::from([retry_form])),
///     can_raise_post_admission_refusal_or_failure: Some(true),
/// });
/// let deps = build_call_clock_deps(
///     BTreeMap::from([(
///         ClockIdentifier::OsClock,
///         build_wired_clock_member(
///             Box::new(RetryWaitPort),
///             WiredClockMemberOverrides {
///                 declaration: Some(declaration),
///             },
///         ),
///     )]),
///     CallClockDepsOverrides::default(),
/// );
/// let retry_params = build_call_clock_params(CallClockParamsOverrides {
///     identifier: None,
///     plan_params: Some(build_clock_stage_plan_params(
///         ClockStagePlanParamsOverrides {
///             required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
///             requested_form: Some(retry_form),
///         },
///     )),
/// });
/// let retry_payload = build_call_clock_payload(CallClockPayloadOverrides {
///     idempotency_key: None,
///     envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
///         ClockRequestProductOverrides {
///             form: Some(retry_form),
///             view: None,
///         },
///     ))),
/// });
/// let read_params = build_call_clock_params(CallClockParamsOverrides::default());
/// let read_payload = build_call_clock_payload(CallClockPayloadOverrides::default());
/// let mut context = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut retry_future = wait_clock_retry(&deps, retry_params, retry_payload);
/// let retry_poll = retry_future.as_mut().poll(&mut context);
/// let mut read_future = wait_clock_retry(&deps, read_params, read_payload);
/// let read_poll = read_future.as_mut().poll(&mut context);
///
/// // Assert
/// let emitted = match retry_poll {
///     Poll::Ready(Ok(product)) => product,
///     Poll::Ready(Err(err)) => return Err(Box::new(err)),
///     Poll::Pending => panic!("expected synchronous completion"),
/// };
/// assert_eq!(
///     emitted.form(),
///     ClockTimestampForm::RetryWindowCompleted(retry_bounds)
/// );
/// assert_eq!(
///     read_poll,
///     Poll::Ready(Err(build_clock_error(ClockErrorConstructorParamsOverrides {
///         disposition: Some(ClockDisposition::ValueRefusal),
///         cause: Some(ClockErrorCause::RefusalDetail(
///             ClockRefusalDetail::ReceiptFormRefusal {
///                 expected_slot: ClockProductSlot::RequestInput,
///             },
///         )),
///     })))
/// );
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "test-support"))]
/// # fn main() {}
/// ```
pub fn wait_clock_retry<'a>(
    deps: &'a CallClockDeps,
    params: CallClockParams,
    payload: CallClockPayload,
) -> CallClockFuture<'a> {
    Box::pin(async move {
        let Some(wired_member) = deps.members.get(&params.identifier) else {
            return Err(ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::ValueRefusal,
                cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier {
                    identifier: params.identifier,
                }),
            }));
        };

        let request_product = match payload.envelope {
            ClockInvocationEnvelope::ResumeByKey => {
                let expected_slot = if wired_member.declaration.performs_irreversible_effect() {
                    ClockProductSlot::TimestampOutput
                } else {
                    ClockProductSlot::RequestInput
                };
                return Err(receipt_form_refusal(expected_slot));
            }
            ClockInvocationEnvelope::Fresh(product) => product,
        };

        if params.plan_params.requested_form.is_read() {
            return Err(receipt_form_refusal(ClockProductSlot::RequestInput));
        }

        let accept_deps = AcceptClockFormsDeps {};
        let accepted_forms = match accept_clock_forms(
            &accept_deps,
            AcceptClockFormsParams {
                declaration: wired_member.declaration.clone(),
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
                return Err(receipt_form_refusal(expected_slot));
            }
        };

        let timestamp_product = wired_member
            .port
            .wait_retry(
                ClockPortParams {
                    plan_params: params.plan_params,
                },
                ClockPortPayload {
                    idempotency_key: payload.idempotency_key,
                    envelope: ClockInvocationEnvelope::Fresh(request_product),
                },
            )
            .await?;

        if timestamp_product.form() != accepted_forms.emitted_timestamp_form {
            return Err(receipt_form_refusal(ClockProductSlot::TimestampOutput));
        }

        Ok(timestamp_product)
    })
}
