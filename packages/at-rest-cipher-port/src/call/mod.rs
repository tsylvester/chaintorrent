//! Single `at-rest-cipher-port` family call entrypoint dispatching by `AtRestCipherIdentifier` over injected `IAtRestCipherPort` bindings, alongside reusable `test-support` producer and consumer contract test runners.
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], upstream custody wrappers and idempotency context primitives in [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`], and secret or single-use custody product forms in [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-port entry folder owns the sole production call entrypoint into `at-rest-cipher-port` so callers — durable lease-fenced saga custody (`idempotency-store-port`), persistent holder keyrings (`custody-port`), `Q17g` pairwise reader `envelope_secrets` synchronization (`pairing-stage-port`), and saga orchestration (`plan-orchestrator`) — invoke `Seal`, `Open`, and `Erase` strictly by `AtRestCipherIdentifier` without receiving concrete or adapter types.
//! Ahead of dynamic dispatch to `IAtRestCipherPort::invoke`, the family call validates caller-supplied `clock-port`-issued `call_started_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, validates stage plan parameters and expected slot descriptors against `AtRestCipherDeclaration::canonical_for_member` through [`crate::acceptance`], and checks `Fresh` payload descriptors non-consumingly.
//! Every unselected-member, zero-start-timestamp, or receipt-form refusal moves unconsumed single-use and secret custody wrappers intact via `into_recoverable_input` into infallible `AtRestCipherError::new`, while outcome events compute elapsed duration deterministically via `completed_at_unix_millis.saturating_sub(call_started_at_unix_millis)` with zero operating-system clock reads (`std::time::Instant` or `std::time::SystemTime`) and emit secret-free direct workspace instrumentation events.
//! `#[cfg(test)]` verification captures all `at_rest_cipher_call` spans and outcome events exclusively via `telemetry_capture::capture::arm` obeying every `docs/agents/standards/testing/tests/telemetry-capture.md` constraint: zero local `tracing::Subscriber` implementations, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks.
//!
//! Requirements:
//! - `CR-07@v2`
//! - `IW-05@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Production family-call collaborators, parameters, and direct return signature (`interface.rs` and `mod.rs`):
//!   - `SharedAtRestCipherPort` (`std::sync::Arc<dyn IAtRestCipherPort>`) and `AtRestCipherPortBindings` (`std::collections::BTreeMap<AtRestCipherIdentifier, SharedAtRestCipherPort>`):
//!     - Names the trait-object handle and ordered member map in `interface.rs` (avoiding inline nested generics in signatures and using `BTreeMap` over closed `AtRestCipherIdentifier` from [`crate::declaration`] so member iteration and diagnostic rendering are deterministic across runs, with zero `HashMap` and zero concrete or vendor types).
//!   - `AtRestCipherCallDeps { pub members: AtRestCipherPortBindings }` (`Clone`, `Send + Sync + 'static`, zero production `Default` implementation):
//!     - Holds only the composition-root-constructed `IAtRestCipherPort` bindings from [`crate::port`] keyed by `AtRestCipherIdentifier`, with zero logger or telemetry wrapper handles because operational spans and events emit directly through the workspace instrumentation facade.
//!     - Implements secret-free `std::fmt::Debug` formatting only the ordered registered `AtRestCipherIdentifier` keys because `dyn IAtRestCipherPort` does not require `Debug` on implementers.
//!   - `AtRestCipherCallParams { pub identifier: AtRestCipherIdentifier, pub plan_params: AtRestCipherPlanParams, pub expected_input_slots: AtRestInputSlotForms }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`):
//!     - Pairs the selected `AtRestCipherIdentifier` with the admitted plan's `AtRestCipherPlanParams` (`operation`, `purpose`, `suite`, `key_binding_mode`, `device_role`) and `expected_input_slots` from [`crate::declaration`] so `call_at_rest_cipher` constructs `AtRestCipherPortParams` directly for `IAtRestCipherPort::invoke` across both `Fresh` and `ResumeByKey` envelopes without guessing slot forms from runtime payloads.
//!   - Reused payload, output, and direct return aliases from [`crate::port`], plus owned family-call function alias (with zero per-function return wrapper structs):
//!     - `AtRestCipherPayload { pub idempotency_key: StageIdempotencyKey, pub call_started_at_unix_millis: u64, pub envelope: AtRestCipherInvocationEnvelope }` over `StageIdempotencyKey` and `MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`] and move-only `AtRestCipherInvocationEnvelope` (`Fresh(AtRestCipherInput)` or `ResumeByKey`), exposing total infallible `into_recoverable_input` across `AtRestCipherPayload`, `AtRestCipherInvocationEnvelope`, `AtRestCipherInput`, `AtRestSealInput`, and `AtRestOpenInput`,
//!       carrying secret and single-use subjects across [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!     - `AtRestCipherOutput` (exposing `const fn completed_at_unix_millis(&self) -> u64` so elapsed outcome durations compute deterministically via `completed_at_unix_millis.saturating_sub(call_started_at_unix_millis)` with zero `std::time::Instant` or `std::time::SystemTime` OS clock reads),
//!       `AtRestCipherCallReturn` (`Result<AtRestCipherOutput, AtRestCipherError>` over `AtRestCipherError` constructed infallibly in typed call paths via `AtRestCipherError::new` from [`crate::error`]) and `AtRestCipherCallFuture<'a>`, alongside owned `AtRestCipherCallFn` (`for<'a> fn(&'a AtRestCipherCallDeps, AtRestCipherCallParams, AtRestCipherPayload) -> AtRestCipherCallFuture<'a>`) in `interface.rs` implemented by `call_at_rest_cipher` in `mod.rs`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`interface.rs` and `mock.rs`):
//!   - Closed contract-check identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` declaration order and `const fn name(self) -> &'static str`:
//!     - `AtRestProducerContractCheck` (`SealedCiphertextConformance`, `OpenedPlaintextRoundTrip`, `ErasureReceiptZeroization`, spellings `"sealed_ciphertext_conformance"`, `"opened_plaintext_round_trip"`, `"erasure_receipt_zeroization"`).
//!     - `AtRestConsumerContractCheck` (`AcceptedFormsAndRelations`, `UnacceptedVariantRejection`, `DeclaredBoundaryEnforcement`, `MalformedInputValueRefusalRecovery`, spellings `"accepted_forms_and_relations"`, `"unaccepted_variant_rejection"`, `"declared_boundary_enforcement"`, `"malformed_input_value_refusal_recovery"`).
//!   - Persisted consumer regression fixture `AtRestConsumerRegressionCase { pub context_form: AtRestContextFormDescriptor, pub corrupted_context_bytes: Vec<u8> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Send + Sync + 'static`), carried in `Vec<AtRestConsumerRegressionCase>` because replay sequence order is meaningful (persisted minimal failing fixtures replay in list order ahead of seeded `proptest` generation via `build_corrupted_at_rest_associated_data_context` and `AtRestAssociatedDataContext::raw_encoding_bytes` from [`crate::declaration`]).
//!   - Reusable four-slot producer-contract runner `run_at_rest_cipher_producer_contract` (`AtRestProducerContractFn`, returning sendable `AtRestProducerContractFuture<'a>` over `AtRestProducerContractReturn` = `Result<AtRestProducerContractSuccessReturn, AtRestProducerContractError>` so async adapter test targets await inner process-boundary ports without blocking threads while in-memory substitute tests poll ready futures directly):
//!     - `AtRestProducerContractDeps { pub call_deps: AtRestCipherCallDeps }` (`Clone`, `Debug`, `Send + Sync + 'static`), `AtRestProducerContractParams { pub identifier: AtRestCipherIdentifier, pub declaration: AtRestCipherDeclaration, pub cases_per_form: u32 }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`), `AtRestProducerContractPayload { pub seed: [u8; 32] }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`), and `AtRestProducerContractSuccessReturn { pub cases_verified: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`).
//!     - `AtRestProducerContractError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` and zero raw secret bytes): `ZeroCasesPerForm`, `IdentifierDisagreement { runner_identifier: AtRestCipherIdentifier, declaration_identifier: AtRestCipherIdentifier }`, `Declaration(AtRestCipherDeclarationError)`, `Composition(AtRestCipherCompositionRefusal)`, `FamilyCall { check: AtRestProducerContractCheck, source: Box<AtRestCipherError> }`, `UnexpectedOutputVariant { check: AtRestProducerContractCheck, expected_operation: AtRestCipherOperation }`, `SingleUseCommitReceiptMismatch { expected_single_use: bool, actual_commit_mode: Option<SingleUseCommitMode> }`, `RoundTripSubjectMismatch { context_form: AtRestContextFormDescriptor, plaintext_form: AtRestPlaintextFormDescriptor }`, and `CaseCounterOverflow`.
//!   - Reusable four-slot consumer-contract runner `run_at_rest_cipher_consumer_contract` (`AtRestConsumerContractFn`, returning sendable `AtRestConsumerContractFuture<'a>` over `AtRestConsumerContractReturn` = `Result<AtRestConsumerContractSuccessReturn, AtRestConsumerContractError>`):
//!     - `AtRestConsumerContractDeps { pub call_deps: AtRestCipherCallDeps }` (`Clone`, `Debug`, `Send + Sync + 'static`), `AtRestConsumerContractParams { pub identifier: AtRestCipherIdentifier, pub declaration: AtRestCipherDeclaration, pub cases_per_form: u32 }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`), `AtRestConsumerContractPayload { pub seed: [u8; 32], pub regressions: Vec<AtRestConsumerRegressionCase> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Send + Sync + 'static`), and `AtRestConsumerContractSuccessReturn { pub cases_verified: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`).
//!     - `AtRestConsumerContractError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` and zero raw secret bytes): `ZeroCasesPerForm`, `IdentifierDisagreement { runner_identifier: AtRestCipherIdentifier, declaration_identifier: AtRestCipherIdentifier }`, `Declaration(AtRestCipherDeclarationError)`, `Composition(AtRestCipherCompositionRefusal)`, `AcceptedCaseFailed { check: AtRestConsumerContractCheck, source: Box<AtRestCipherError> }`, `UnacceptedVariantAdmitted { check: AtRestConsumerContractCheck, operation: AtRestCipherOperation }`, `BoundaryViolationAdmitted { context_form: AtRestContextFormDescriptor, attempted_bytes: usize }`, `WrongRefusalDisposition { check: AtRestConsumerContractCheck, actual_disposition: AtRestCipherDisposition }`, `MissingSingleUseRecovery { check: AtRestConsumerContractCheck, plaintext_form: AtRestPlaintextFormDescriptor }`, and `CaseCounterOverflow`.
//!   - Builders and production-typed function mocks (`mock.rs`):
//!     - Handed-collaborator builders (taking injected `AtRestCipherPortBindings` or `AtRestCipherCallDeps` ahead of `Default`-derived overrides so `call` remains acyclic above downstream `port_substitute`): `AtRestCipherCallDepsOverrides`, `build_at_rest_cipher_call_deps`, `AtRestProducerContractDepsOverrides`, `build_at_rest_producer_contract_deps`, `AtRestConsumerContractDepsOverrides`, and `build_at_rest_consumer_contract_deps`.
//!     - Value builders (constructing default `AtRestCipherDeclaration` fields via infallible `AtRestCipherDeclaration::canonical_for_member` over `AtRestCanonicalDeclarationParams` in [`crate::declaration`]): `AtRestCipherCallParamsOverrides`, `build_at_rest_cipher_call_params`, `AtRestConsumerRegressionCaseOverrides`, `build_at_rest_consumer_regression_case`, `AtRestProducerContractParamsOverrides`, `build_at_rest_producer_contract_params`, `AtRestProducerContractPayloadOverrides`, `build_at_rest_producer_contract_payload`, `AtRestProducerContractSuccessReturnOverrides`, `build_at_rest_producer_contract_success_return`, `AtRestConsumerContractParamsOverrides`, `build_at_rest_consumer_contract_params`, `AtRestConsumerContractPayloadOverrides`, `build_at_rest_consumer_contract_payload`, `AtRestConsumerContractSuccessReturnOverrides`, and `build_at_rest_consumer_contract_success_return`.
//!     - Function mocks matching their `*Fn` signatures with zero extra parameters: `mock_call_at_rest_cipher`, `mock_run_at_rest_cipher_producer_contract`, and `mock_run_at_rest_cipher_consumer_contract`.
//!
//! Branches (`call_at_rest_cipher`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.members.get(&params.identifier)` returns `None` for the requested `AtRestCipherIdentifier`, under either `AtRestCipherInvocationEnvelope::Fresh` or `AtRestCipherInvocationEnvelope::ResumeByKey`.
//!   Decision: enters the family-call instrumentation span carrying `payload.idempotency_key` (`correlation_id`, `stage_identity_digest`, `scope_kind`), `params.plan_params.operation.name()`, and `params.identifier.name()`, refuses dispatch before any port call, and moves any unconsumed `AtRestCustodySubject` and/or `pairwise_session_key` `SecretWrapper` out of `payload` via total infallible `AtRestCipherPayload::into_recoverable_input` (`None` when neither wrapper is present).
//!   Constructs `AtRestCipherError` infallibly via `AtRestCipherError::new` (`AtRestCipherErrorNewParams` with `AtRestCipherTypedFailure::PreEffectRefusal { disposition: AtRestPreEffectDisposition::PreEffectFailure, detail: AtRestLiveRefusalDetail::UnselectedIdentifier { identifier: params.identifier }, recoverable_input }`) and emits the structured failure event with deterministic `duration_millis = 0_u64` (zero `std::time::Instant` or `std::time::SystemTime` OS clock reads) and closed identifiers/form descriptors alone (`CR-07`).
//!   Dependency: `BTreeMap::get`, `StageIdempotencyKey` accessors in [`boundary_wrappers::idempotency_primitives`], `AtRestCipherIdentifier::name` and `AtRestCipherOperation::name` in [`crate::declaration`], `AtRestCipherPayload::into_recoverable_input` in [`crate::port`], and `AtRestCipherError::new` in [`crate::error`].
//!   Outcome: returns `Err(AtRestCipherError)` inside `AtRestCipherCallFuture` with `disposition() == AtRestCipherDisposition::PreEffectFailure`, `operation() == params.plan_params.operation`, `cause()` carrying `AtRestCipherRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, and `into_unconsumed_input()` returning any moved secret or single-use wrappers intact. The `at_rest_cipher_call` span and this outcome event are verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` implementations, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks.
//! - `BRANCH-CALL-ZERO-START-TIMESTAMP-REFUSED@v2`: Condition: `deps.members` contains a binding for `params.identifier`, and `payload.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`), under either `AtRestCipherInvocationEnvelope::Fresh` or `AtRestCipherInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses an uninitialized zero caller-supplied `clock-port` start timestamp ahead of slot-form acceptance and port dispatch (enforcing deterministic caller-supplied wall-clock arithmetic with zero `std::time::Instant` or `std::time::SystemTime` OS clock reads), and moves any unconsumed `AtRestCustodySubject` and/or `pairwise_session_key` `SecretWrapper` out of `payload` via total infallible `AtRestCipherPayload::into_recoverable_input`.
//!   Constructs `AtRestCipherError` infallibly via `AtRestCipherError::new` (`AtRestCipherErrorNewParams` with `AtRestCipherTypedFailure::PreEffectRefusal { disposition: AtRestPreEffectDisposition::ValueRefusal, detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot: AtRestReceiptSlot::ClockTimestamp }, recoverable_input }`) and emits the secret-free structured refusal event with deterministic `duration_millis = 0_u64` (`CR-07`).
//!   Dependency: `MIN_ISSUED_AT_UNIX_MILLIS` in [`boundary_wrappers::idempotency_primitives`], `AtRestCipherPayload::into_recoverable_input` in [`crate::port`], and `AtRestCipherError::new` and `AtRestReceiptSlot::ClockTimestamp` in [`crate::error`].
//!   Outcome: returns `Err(AtRestCipherError)` inside `AtRestCipherCallFuture` with `disposition() == AtRestCipherDisposition::ValueRefusal`, `operation() == params.plan_params.operation`, `cause()` carrying `AtRestCipherRefusalDetail::ReceiptFormRefusal { expected_slot: AtRestReceiptSlot::ClockTimestamp }`, and `into_unconsumed_input()` returning any moved secret or single-use wrappers intact. The `at_rest_cipher_call` span and this outcome event are verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` implementations, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks.
//! - `BRANCH-CALL-EXPECTED-SLOTS-REFUSED@v2`: Condition: `deps.members` contains a binding for `params.identifier`, `payload.call_started_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, and `accept_at_rest_cipher_forms` over `AtRestCipherDeclaration::canonical_for_member(AtRestCanonicalDeclarationParams { identifier: params.identifier })`, `params.plan_params`, and `params.expected_input_slots` returns `Err(refusal)`.
//!   Every valid least-authority `AtRestCipherDeclaration` is a subset of `AtRestCipherDeclaration::canonical_for_member`, so canonical pre-checking refuses invalid `plan_params`, `OperationSlotMismatch`, `ContextPurposeMismatch`, `ContextDeviceRoleMismatch`, invalid `pairwise_session_key_form`, `CR-07` `MemoryOnly` persistence, `IW-05` `Reader` or `PairwiseReaderSync` violations, invalid `ciphertext_form`, `CiphertextContextMismatch`, and incompatible `erasure_reason` ahead of dispatch without rejecting narrower member scopes.
//!   Decision: maps `refusal` deterministically to its offending `AtRestReceiptSlot` (`AssociatedDataContext` for context/purpose/device-role refusals, `PairwiseSessionKey` for session-key form refusals, `Ciphertext` for ciphertext-descriptor, cross-slot context, and `Open` operation-slot refusals on `Open`/`Erase`, `ErasureReason` for `IncompatibleErasureReason` or `Erase` operation-slot mismatches, and `PlaintextSubject` for `Seal` plaintext/target/ceiling/operation refusals).
//!   Moves any unconsumed `AtRestCustodySubject` and/or `pairwise_session_key` out of `payload` via total infallible `AtRestCipherPayload::into_recoverable_input`, constructs `AtRestCipherError` infallibly via `AtRestCipherError::new` (`AtRestCipherErrorNewParams` with `AtRestCipherTypedFailure::PreEffectRefusal { disposition: AtRestPreEffectDisposition::ValueRefusal, detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot }, recoverable_input }`), and emits the secret-free structured refusal event with deterministic `duration_millis = 0_u64` (`CR-07`, `IW-05`).
//!   Dependency: `AtRestCipherDeclaration::canonical_for_member` and `AtRestCanonicalDeclarationParams` in [`crate::declaration`], `accept_at_rest_cipher_forms` in [`crate::acceptance`], `AtRestCipherPayload::into_recoverable_input` in [`crate::port`], and `AtRestCipherError::new` in [`crate::error`].
//!   Outcome: returns `Err(AtRestCipherError)` inside `AtRestCipherCallFuture` with `disposition() == AtRestCipherDisposition::ValueRefusal`, `operation() == params.plan_params.operation`, `cause()` carrying `AtRestCipherRefusalDetail::ReceiptFormRefusal { expected_slot }`, and `into_unconsumed_input()` returning any moved secret or single-use wrappers intact. The `at_rest_cipher_call` span and this outcome event are verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` implementations, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks.
//! - `BRANCH-CALL-FRESH-RECEIPT-SLOT-MISMATCH@v2`: Condition: `deps.members` contains `params.identifier`, `payload.call_started_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, `accept_at_rest_cipher_forms` admits `(params.plan_params, params.expected_input_slots)`, and `payload.envelope` is `AtRestCipherInvocationEnvelope::Fresh(ref input)` whose operation arm or borrowed slot descriptors (`context.form_descriptor()`, `pairwise_session_key.as_ref().map(SecretWrapper::form_descriptor)`, `subject.form_descriptor()`, `ciphertext.form_descriptor()`, or `erasure_reason`) disagree with `params.expected_input_slots`.
//!   Decision: inspects `Fresh` descriptors non-consumingly in fixed slot order (`AssociatedDataContext`, `PairwiseSessionKey`, `PlaintextSubject` on `Seal`; `AssociatedDataContext`, `PairwiseSessionKey`, `Ciphertext` on `Open`; `AssociatedDataContext`, `Ciphertext`, `ErasureReason` on `Erase`; or the expected arm's primary slot on arm mismatch — `PlaintextSubject` on `Seal`, `Ciphertext` on `Open`, `ErasureReason` on `Erase`).
//!   Moves any unconsumed `AtRestCustodySubject` and/or `pairwise_session_key` out of `payload` via total infallible `AtRestCipherPayload::into_recoverable_input` without invoking the port, constructs `AtRestCipherError` infallibly via `AtRestCipherError::new` (`AtRestCipherErrorNewParams` with `AtRestCipherTypedFailure::PreEffectRefusal { disposition: AtRestPreEffectDisposition::ValueRefusal, detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot }, recoverable_input }`), and emits the secret-free structured refusal event with deterministic `duration_millis = 0_u64` (`CR-07`).
//!   Dependency: `AtRestAssociatedDataContext::form_descriptor`, `AtRestCustodySubject::form_descriptor`, and `AtRestCiphertextProduct::form_descriptor` in [`crate::declaration`], `SecretWrapper::form_descriptor` in [`boundary_wrappers::secret_wrapper`], `AtRestCipherPayload::into_recoverable_input` in [`crate::port`], and `AtRestCipherError::new` in [`crate::error`].
//!   Outcome: returns `Err(AtRestCipherError)` inside `AtRestCipherCallFuture` with `disposition() == AtRestCipherDisposition::ValueRefusal`, `operation() == params.plan_params.operation`, `cause()` carrying `AtRestCipherRefusalDetail::ReceiptFormRefusal { expected_slot }`, and `into_unconsumed_input()` returning any moved secret or single-use wrappers intact. The `at_rest_cipher_call` span and this outcome event are verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` implementations, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks.
//! - `BRANCH-CALL-PORT-ERROR-PROPAGATED@v2`: Condition: `deps.members` contains `params.identifier`, pre-dispatch `call_started_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, acceptance, and `Fresh` / `ResumeByKey` checks succeed, and `member_port.invoke(AtRestCipherPortParams { plan_params: params.plan_params, expected_input_slots: params.expected_input_slots }, payload).await` returns `Err(error)`.
//!   Decision: copies `call_started_at_unix_millis` and clones the `SharedAtRestCipherPort` handle before awaiting so zero borrow or lock spans `.await`, emits the structured error event carrying deterministic `duration_millis = 0_u64` (zero `std::time::Instant` or `std::time::SystemTime` OS clock reads), `error.disposition().name()`, `error.cause_kind().name()`, `error.refusal_detail()` canonical spellings, and `error.recoverable_input_descriptors()` form descriptors alone (`CR-07`), and surfaces `error` unchanged so opaque `MemberSource` reference downcasting and `AtRestRecoverableInput` wrappers remain intact.
//!   Dependency: `IAtRestCipherPort::invoke` in [`crate::port`] and non-consuming inspectors on `AtRestCipherError` in [`crate::error`].
//!   Outcome: returns `Err(error)` unchanged inside `AtRestCipherCallFuture`. The `at_rest_cipher_call` span and this outcome event are verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` implementations, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks.
//! - `BRANCH-CALL-EMITTED-OUTPUT-FORM-MISMATCH@v2`: Condition: `member_port.invoke(...).await` returns `Ok(output)` whose `output.completed_at_unix_millis() < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`), or whose `AtRestCipherOutput` arm, product `form_descriptor()`, or `Seal` `single_use_commit_receipt` presence disagrees with the `AtRestComputedOutputForms` computed by `accept_at_rest_cipher_forms` for `(params.plan_params, params.expected_input_slots)`.
//!   Decision: compares `output` non-consumingly against `MIN_ISSUED_AT_UNIX_MILLIS` (`AtRestReceiptSlot::ClockTimestamp`) and `AtRestComputedOutputForms` (`Ciphertext` and single-use `PlaintextSubject` receipt alignment on `SealedCiphertext`, `PlaintextSubject` on `OpenedPlaintext`, `ErasureReceipt` on `ErasureConfirmed`), computes deterministic `duration_millis = output.completed_at_unix_millis().saturating_sub(call_started_at_unix_millis)` with zero `std::time::Instant` or `std::time::SystemTime` OS clock reads, and drops `output` so any decrypted secret or single-use buffer zeroizes in place (`CR-07`).
//!   Constructs `AtRestCipherError` infallibly via `AtRestCipherError::new` — classifying read-only `Open` mismatches under `AtRestCipherTypedFailure::PreEffectRefusal` (`AtRestPreEffectDisposition::ValueRefusal`, `recoverable_input: None`) and post-call `Seal` / `Erase` mismatches under `AtRestCipherTypedFailure::PostEffectRefusal` (`AtRestPostEffectDisposition::SettledPostEffect`) with `AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot }` — and emits the secret-free structured failure event.
//!   Dependency: `IAtRestCipherPort::invoke` and `AtRestCipherOutput::completed_at_unix_millis` in [`crate::port`], `MIN_ISSUED_AT_UNIX_MILLIS` in [`boundary_wrappers::idempotency_primitives`], `AtRestCiphertextProduct::form_descriptor`, `AtRestCustodySubject::form_descriptor`, `AtRestPlaintextFormDescriptor::is_single_use`, and `AtRestErasureReceiptProduct::form_descriptor` in [`crate::declaration`], `AtRestCipherError::new` and `AtRestReceiptSlot` in [`crate::error`], and `u64::saturating_sub`.
//!   Outcome: returns `Err(AtRestCipherError)` inside `AtRestCipherCallFuture` carrying `AtRestCipherRefusalDetail::ReceiptFormRefusal { expected_slot }` (`AtRestCipherDisposition::ValueRefusal` on `Open`, `AtRestCipherDisposition::SettledPostEffectFailure` on `Seal` / `Erase`) and `recoverable_input == None`. The `at_rest_cipher_call` span and this outcome event are verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` implementations, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks.
//! - `BRANCH-CALL-SUCCESS@v2`: Condition: `deps.members` contains `params.identifier`, pre-dispatch `call_started_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, acceptance, and `Fresh` / `ResumeByKey` checks succeed, `member_port.invoke(...).await` returns `Ok(output)`, and `output` satisfies `output.completed_at_unix_millis() >= MIN_ISSUED_AT_UNIX_MILLIS` and matches `AtRestComputedOutputForms` (including `single_use_commit_receipt.is_some() == plaintext_form.is_single_use()` on `SealedCiphertext`).
//!   Decision: computes deterministic caller-supplied wall-clock elapsed duration via `output.completed_at_unix_millis().saturating_sub(call_started_at_unix_millis)` with zero `std::time::Instant` or `std::time::SystemTime` OS clock reads, and emits the structured completion event in the family-call span carrying `duration_millis`, `params.plan_params.operation.name()`, and the emitted output form descriptor without reading or formatting secret bytes (`CR-07`, `IW-05`).
//!   Dependency: `MIN_ISSUED_AT_UNIX_MILLIS` in [`boundary_wrappers::idempotency_primitives`], `accept_at_rest_cipher_forms` in [`crate::acceptance`], `IAtRestCipherPort::invoke` and `AtRestCipherOutput::completed_at_unix_millis` in [`crate::port`], and `u64::saturating_sub`.
//!   Outcome: returns `Ok(output)` (`AtRestCipherOutput`) directly inside `AtRestCipherCallFuture`. The `at_rest_cipher_call` span and this outcome event are verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` implementations, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks.
//!
//! Branches (`AtRestCipherCallDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY`: Condition: `AtRestCipherCallDeps` (or `test-support` `AtRestProducerContractDeps` / `AtRestConsumerContractDeps`) is formatted via `std::fmt::Debug`.
//!   Decision: formats the ordered `BTreeMap` keys of registered `AtRestCipherIdentifier` members without requiring `Debug` on `dyn IAtRestCipherPort` or inspecting adapter state.
//!   Dependency: `BTreeMap::keys` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes the registered-identifier `Debug` summary and returns `std::fmt::Result`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `AtRestProducerContractCheck`, `AtRestConsumerContractCheck`, `run_at_rest_cipher_producer_contract`, `run_at_rest_cipher_consumer_contract`, and contract-error `Display` / `std::error::Error::source`):
//! - `BRANCH-CONTRACT-CHECK-ORDER-AND-SPELLING`: Condition: `AtRestProducerContractCheck` or `AtRestConsumerContractCheck` is queried via `ALL`, `name(self)`, `Ord::cmp`, or `BTreeSet` insertion, or `AtRestCipherCallParams` values are compared via `Ord`.
//!   Decision: derived `Ord` orders every closed check set strictly in ascending declaration order matching `ALL`, orders `AtRestCipherCallParams` deterministically by `(identifier, plan_params, expected_input_slots)`, and exhaustive `match` maps each check variant to its distinct lowercase snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns the canonical `&'static str` spelling and preserves `ALL` order identically across `BTreeSet` iteration.
//! - `BRANCH-PRODUCER-CONTRACT-INVALID-PARAMS`: Condition: `params.cases_per_form == 0`, `params.declaration.member_identifier() != params.identifier`, or `usize::checked_add(1)` overflows while tallying verified producer cases.
//!   Decision: refuses zero-sample producer runs, member-versus-declaration mismatches, or counter overflow fail-closed without claiming producer conformance.
//!   Dependency: `AtRestCipherDeclaration::member_identifier` in [`crate::declaration`] and `usize::checked_add`.
//!   Outcome: returns `Err(AtRestProducerContractError::ZeroCasesPerForm)`, `Err(AtRestProducerContractError::IdentifierDisagreement { runner_identifier: params.identifier, declaration_identifier: params.declaration.member_identifier() })`, or `Err(AtRestProducerContractError::CaseCounterOverflow)` inside `AtRestProducerContractFuture`.
//! - `BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-FAILURE`: Condition: across seeded valid `(context_form, plaintext_form, pairwise_session_key)` combinations accepted by `params.declaration`, `call_at_rest_cipher` returns `Err(error)` on `Seal`, `Open`, or purpose-admitted `Erase`, returns an unexpected `AtRestCipherOutput` arm or mismatched `SingleUseCommitReceipt` presence/mode, emits an `AtRestCiphertextProduct` or `AtRestErasureReceiptProduct` failing `decode_receipt`, or reconstructs an `AtRestCustodySubject` on `Open` failing `stage_custody_plaintext` / upstream `decode_receipt` conformance or constant-time equality with the sealed input (`CR-07`, `IW-05`).
//!   Decision: halts at the violated producer check (`SealedCiphertextConformance`, `OpenedPlaintextRoundTrip`, or `ErasureReceiptZeroization`) and surfaces the offending check or callee error intact with zero raw secret bytes.
//!   Dependency: `call_at_rest_cipher`, `accept_at_rest_cipher_forms` in [`crate::acceptance`], and `AtRestCiphertextProduct::decode_receipt`, `AtRestErasureReceiptProduct::decode_receipt`, and `AtRestCustodySubject::stage_custody_plaintext` in [`crate::declaration`].
//!   Outcome: returns `Err(AtRestProducerContractError)` (`FamilyCall`, `Declaration`, `Composition`, `UnexpectedOutputVariant`, `SingleUseCommitReceiptMismatch`, or `RoundTripSubjectMismatch`) inside `AtRestProducerContractFuture`.
//! - `BRANCH-PRODUCER-CONTRACT-SUCCESS`: Condition: `params.cases_per_form >= 1`, `params.declaration.member_identifier() == params.identifier`, and every seeded accepted input combination across `Seal`, `Open`, and purpose-admitted `Erase` emits outputs passing `AtRestCiphertextProduct::decode_receipt`, single-use `SingleUseCommitMode::DurableStoreCustody` commit-receipt rules (`CR-07`), `Open` subject conformance and constant-time round-trip equality, and `AtRestErasureReceiptProduct::decode_receipt` confirming `key_material_zeroized == true` (`CR-07`, `IW-05`).
//!   Decision: tallies verified producer cases via checked `usize::checked_add(1)`.
//!   Dependency: `call_at_rest_cipher`, `accept_at_rest_cipher_forms` in [`crate::acceptance`], seeded `arb_*` form builders and `decode_receipt` decoders in [`crate::declaration`], `SingleUseCommitMode` in [`boundary_wrappers::single_use_wrapper`], and `usize::checked_add`.
//!   Outcome: returns `Ok(AtRestProducerContractSuccessReturn { cases_verified })` inside `AtRestProducerContractFuture`.
//! - `BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS`: Condition: `params.cases_per_form == 0`, `params.declaration.member_identifier() != params.identifier`, or `usize::checked_add(1)` overflows while tallying verified consumer cases.
//!   Decision: refuses zero-sample consumer runs, member-versus-declaration mismatches, or counter overflow fail-closed without claiming consumer conformance.
//!   Dependency: `AtRestCipherDeclaration::member_identifier` in [`crate::declaration`] and `usize::checked_add`.
//!   Outcome: returns `Err(AtRestConsumerContractError::ZeroCasesPerForm)`, `Err(AtRestConsumerContractError::IdentifierDisagreement { runner_identifier: params.identifier, declaration_identifier: params.declaration.member_identifier() })`, or `Err(AtRestConsumerContractError::CaseCounterOverflow)` inside `AtRestConsumerContractFuture`.
//! - `BRANCH-CONSUMER-CONTRACT-VIOLATION`: Condition: any persisted `AtRestConsumerRegressionCase` (replayed in `payload.regressions` list order ahead of seeded generation) or seeded consumer check violates its `AtRestConsumerContractCheck` invariant:
//!   `AcceptedFormsAndRelations` fails on an accepted form or cross-slot relational tuple; or `UnacceptedVariantRejection` admits an unaccepted closed descriptor variant (`MemoryOnly` secret or product, `Reader`-forbidden `Root` secret, non-`RecipientEnvelopeSecret` `PairwiseReaderSync` target, declaration-excluded context or target kind, or purpose-incompatible `AtRestErasureReason`).
//!   Or `DeclaredBoundaryEnforcement` rejects an exact declared bound (`1` byte, `max_plaintext_bytes`, `16..=262_128` pairwise bytes, `32`-byte session key, `slot_index` `0` and `15`, `keyring_blob_version == 1`, `call_started_at_unix_millis == MIN_ISSUED_AT_UNIX_MILLIS`) or admits an out-of-bounds neighbor (`0`, `max_plaintext_bytes + 1`, `15` and `262_129` pairwise bytes, `31`- and `33`-byte session keys, `slot_index == 16`, `keyring_blob_version == 0`, `call_started_at_unix_millis == 0`);
//!   or `MalformedInputValueRefusalRecovery` fails to return `AtRestCipherDisposition::ValueRefusal` preserving unconsumed single-use `AtRestCustodySubject` and `pairwise_session_key` wrappers by move on a malformed encoding, tampered associated-data context or AEAD tag, all-zero session key, zero `call_started_at_unix_millis` timestamp (`AtRestReceiptSlot::ClockTimestamp`), or mismatched receipt slot.
//!   Decision: halts at the violated consumer contract invariant and returns the typed `AtRestConsumerContractError` naming the offending `AtRestConsumerContractCheck` without exposing raw secret bytes (`CR-07`, `IW-05`).
//!   Dependency: `call_at_rest_cipher`, `accept_at_rest_cipher_forms` in [`crate::acceptance`], `AtRestAssociatedDataContext::raw_encoding_bytes`, `build_corrupted_at_rest_associated_data_context`, and `arb_*` / `arb_malformed_*` strategies in [`crate::declaration`], and `AtRestCipherError::into_unconsumed_input` in [`crate::error`].
//!   Outcome: returns `Err(AtRestConsumerContractError)` (`AcceptedCaseFailed`, `UnacceptedVariantAdmitted`, `BoundaryViolationAdmitted`, `WrongRefusalDisposition`, `MissingSingleUseRecovery`, `Declaration`, or `Composition`) inside `AtRestConsumerContractFuture`.
//! - `BRANCH-CONSUMER-CONTRACT-SUCCESS`: Condition: `params.cases_per_form >= 1`, `params.declaration.member_identifier() == params.identifier`, and all replayed `payload.regressions` fixtures plus all closed `AtRestConsumerContractCheck` suites (`AcceptedFormsAndRelations`, `UnacceptedVariantRejection`, `DeclaredBoundaryEnforcement`, and `MalformedInputValueRefusalRecovery`) pass with `AtRestCipherDisposition::ValueRefusal` and intact by-move single-use and secret wrapper recovery on every invalid or malformed pre-effect input (`CR-07`, `IW-05`).
//!   Decision: tallies verified consumer cases via checked `usize::checked_add(1)`.
//!   Dependency: `call_at_rest_cipher`, `accept_at_rest_cipher_forms` in [`crate::acceptance`], `arb_*` and `arb_malformed_*` strategies in [`crate::declaration`], `AtRestCipherError::into_unconsumed_input` in [`crate::error`], and `usize::checked_add`.
//!   Outcome: returns `Ok(AtRestConsumerContractSuccessReturn { cases_verified })` inside `AtRestConsumerContractFuture`.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`: Condition: `AtRestProducerContractError` or `AtRestConsumerContractError` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: formats canonical identifier and check spellings (`name()`) and declared byte bounds alone with zero raw secret bytes (`CR-07`), and delegates `Error::source` to `Some(inner)` on `Declaration`, `Composition`, `FamilyCall`, and `AcceptedCaseFailed` while returning `None` on local leaf variants.
//!   Dependency: `AtRestProducerContractCheck::name`, `AtRestConsumerContractCheck::name`, and `Error::source` on [`crate::declaration`], [`crate::acceptance`], and [`crate::error`] error types.
//!   Outcome: writes secret-free diagnostic text returning `std::fmt::Result`, or returns `Option<&(dyn std::error::Error + 'static)>`.

#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_checks;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_malformed;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_refusal;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_unaccepted;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
#[cfg(any(test, feature = "test-support"))]
mod contract_traits;
mod dispatch;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_outcomes;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_fresh_and_traits;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_support_port;

#[cfg(any(test, feature = "test-support"))]
pub use self::contract_consumer::run_at_rest_cipher_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::contract_producer::run_at_rest_cipher_producer_contract;
pub use self::interface::{
    AtRestCipherCallDeps, AtRestCipherCallFn, AtRestCipherCallParams, AtRestCipherPortBindings,
    SharedAtRestCipherPort,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    AtRestConsumerContractCheck, AtRestConsumerContractDeps, AtRestConsumerContractError,
    AtRestConsumerContractFn, AtRestConsumerContractFuture, AtRestConsumerContractParams,
    AtRestConsumerContractPayload, AtRestConsumerContractReturn,
    AtRestConsumerContractSuccessReturn, AtRestConsumerRegressionCase, AtRestProducerContractCheck,
    AtRestProducerContractDeps, AtRestProducerContractError, AtRestProducerContractFn,
    AtRestProducerContractFuture, AtRestProducerContractParams, AtRestProducerContractPayload,
    AtRestProducerContractReturn, AtRestProducerContractSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AtRestCipherCallDepsOverrides, AtRestCipherCallParamsOverrides,
    AtRestConsumerContractDepsOverrides, AtRestConsumerContractParamsOverrides,
    AtRestConsumerContractPayloadOverrides, AtRestConsumerContractSuccessReturnOverrides,
    AtRestConsumerRegressionCaseOverrides, AtRestProducerContractDepsOverrides,
    AtRestProducerContractParamsOverrides, AtRestProducerContractPayloadOverrides,
    AtRestProducerContractSuccessReturnOverrides, build_at_rest_cipher_call_deps,
    build_at_rest_cipher_call_params, build_at_rest_consumer_contract_deps,
    build_at_rest_consumer_contract_params, build_at_rest_consumer_contract_payload,
    build_at_rest_consumer_contract_success_return, build_at_rest_consumer_regression_case,
    build_at_rest_producer_contract_deps, build_at_rest_producer_contract_params,
    build_at_rest_producer_contract_payload, build_at_rest_producer_contract_success_return,
    mock_call_at_rest_cipher, mock_run_at_rest_cipher_consumer_contract,
    mock_run_at_rest_cipher_producer_contract,
};

use crate::port::{AtRestCipherCallFuture, AtRestCipherPayload};

/// Single `at-rest-cipher-port` family call entrypoint dispatching by [`crate::declaration::AtRestCipherIdentifier`] over injected [`crate::port::IAtRestCipherPort`] bindings (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07, IW-05, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY
/// // Contract: call_at_rest_cipher refuses an unbound member identifier with PreEffectFailure while preserving unconsumed wrappers by move, and Debug on AtRestCipherCallDeps renders registered identifiers only.
/// // Arrange: empty AtRestCipherCallDeps, canonical Seal AtRestCipherCallParams, and a Fresh Seal AtRestCipherPayload.
/// // Act: format deps via Debug, invoke call_at_rest_cipher, and poll the returned sendable future.
/// // Assert: Debug lists AtRestCipherCallDeps without adapter internals and call_at_rest_cipher returns PreEffectFailure carrying UnselectedIdentifier and the unconsumed custody subject.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use at_rest_cipher_port::call::{
///     AtRestCipherCallDeps, AtRestCipherCallParams, call_at_rest_cipher,
/// };
/// use at_rest_cipher_port::declaration::{
///     AT_REST_AES_256_KEY_BYTES, AtRestAssociatedDataContext, AtRestCipherIdentifier,
///     AtRestCipherOperation, AtRestCipherPlanParams, AtRestCipherSuiteIdentifier,
///     AtRestContextConstructorParams, AtRestContextFormDescriptor, AtRestContextView,
///     AtRestCustodyPurpose, AtRestCustodySubject, AtRestInputSlotForms, AtRestKeyBindingMode,
///     AtRestPlaintextFormDescriptor, AtRestRecoverableInput, AtRestSealInputSlots,
///     DeviceCustodyRole, HolderKeyringContextView, MIN_ISSUED_AT_UNIX_MILLIS,
/// };
/// use at_rest_cipher_port::error::{
///     AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
///     AtRestLiveRefusalDetail, AtRestPreEffectDisposition,
/// };
/// use at_rest_cipher_port::port::{
///     AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayload, AtRestSealInput,
/// };
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
///     PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
///     HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, InitialPqKeyCommitmentView,
///     PqKeyCommitment, PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor,
///     PqKeyCommitmentView, SignatureSchemeId,
/// };
///
/// // Arrange
/// let deps = AtRestCipherCallDeps {
///     members: BTreeMap::new(),
/// };
/// let secret_form = SecretFormDescriptor::WrappingKey {
///     declared_byte_length: AT_REST_AES_256_KEY_BYTES,
/// };
/// let plaintext_form = AtRestPlaintextFormDescriptor::SecretBuffer { secret_form };
/// let context_form = AtRestContextFormDescriptor::HolderKeyringRootEvm;
/// let params = AtRestCipherCallParams {
///     identifier: AtRestCipherIdentifier::Aes256Gcm,
///     plan_params: AtRestCipherPlanParams {
///         operation: AtRestCipherOperation::Seal,
///         purpose: AtRestCustodyPurpose::HolderKeyring,
///         suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
///         key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
///         device_role: Some(DeviceCustodyRole::Root),
///     },
///     expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
///         plaintext_form,
///         context_form,
///         pairwise_session_key_form: None,
///     }),
/// };
/// let holder_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })
/// .expect("valid EVM principal");
/// let pq_anchor_commitment = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })
/// .expect("valid PQ anchor commitment");
/// let device_signer_commitment =
///     HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
///         form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         view: HandshakeKeyCommitmentView {
///             scheme_id: SignatureSchemeId::MlDsa87,
///             commitment: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///         },
///     })
///     .expect("valid handshake commitment");
/// let context = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
///     form_descriptor: context_form,
///     view: AtRestContextView::HolderKeyring(HolderKeyringContextView {
///         holder_principal,
///         device_role: DeviceCustodyRole::Root,
///         pq_anchor_commitment,
///         device_signer_commitment,
///         wrapping_key_slot_id: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///         keyring_blob_version: 1,
///     }),
/// })
/// .expect("valid HolderKeyring context");
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: vec![0x55_u8; AT_REST_AES_256_KEY_BYTES],
/// })
/// .expect("valid wrapping key");
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x66_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x77_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
/// })
/// .expect("valid idempotency key");
/// let payload = AtRestCipherPayload {
///     idempotency_key,
///     call_started_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
///     envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(AtRestSealInput {
///         subject: AtRestCustodySubject::SecretBuffer(secret),
///         context,
///         pairwise_session_key: None,
///     })),
/// };
///
/// // Act
/// let debug_text = format!("{deps:?}");
/// let mut fut = call_at_rest_cipher(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(Err(err)) = Pin::as_mut(&mut fut).poll(&mut cx) else {
///     panic!("expected ready PreEffectFailure refusal");
/// };
///
/// // Assert
/// let expected_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: vec![0x55_u8; AT_REST_AES_256_KEY_BYTES],
/// })
/// .expect("valid wrapping key");
/// let expected_err = AtRestCipherError::new(AtRestCipherErrorNewParams {
///     operation: AtRestCipherOperation::Seal,
///     failure: AtRestCipherTypedFailure::PreEffectRefusal {
///         disposition: AtRestPreEffectDisposition::PreEffectFailure,
///         detail: AtRestLiveRefusalDetail::UnselectedIdentifier {
///             identifier: AtRestCipherIdentifier::Aes256Gcm,
///         },
///         recoverable_input: Some(AtRestRecoverableInput::CustodySubject(
///             AtRestCustodySubject::SecretBuffer(expected_secret),
///         )),
///     },
/// });
/// assert!(debug_text.contains("AtRestCipherCallDeps"));
/// assert_eq!(err, expected_err);
/// assert!(err.into_unconsumed_input().is_some());
/// ```
pub fn call_at_rest_cipher<'a>(
    deps: &'a AtRestCipherCallDeps,
    params: AtRestCipherCallParams,
    payload: AtRestCipherPayload,
) -> AtRestCipherCallFuture<'a> {
    self::dispatch::execute_call_at_rest_cipher(deps, params, payload)
}
