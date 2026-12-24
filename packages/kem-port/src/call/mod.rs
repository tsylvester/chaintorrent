//! Single credential key-encapsulation family call entrypoint and `test-support` contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::delivery_statements`], and [`protocol_products::compatibility_suite`].
//!
//! This entry family-port folder owns the sole production call router into `kem-port` (`call_kem`), keeping stage concretes, workflows, and composition roots isolated from concrete packages and algebraic pairing or lattice types while enforcing deterministic `BTreeMap<KemIdentifier, Arc<dyn IKemPort>>` member lookup, pre-dispatch receipt acceptance via [`crate::acceptance`], move-only pre-effect recovery of single-use `IssuanceSecretProduct` and `SingleUseCredentialProduct` inputs on every refusal, and secret-free structured `tracing` boundary span and outcome-event observability across pre-dispatch refusal and member invocation boundaries.
//! Behind `#[cfg(any(test, feature = "test-support"))]`, it owns `KemCall*` builders, a concrete-independent deterministic `IKemPort` test member, `proptest` valid related-tuple and unaccepted/malformed input generators, and reusable async producer and consumer contract test runners (`run_kem_producer_contract` and `run_kem_consumer_contract`) with deterministic shrinking and persisted regression replay executed by every `concrete-kem-*` package.
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Requirements:
//! - `CD-08@v2`
//! - `CR-08@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Production collaborator-map, function-signature, parameter, envelope, payload, and family-call entrypoint surface (returning `KemPortCallFuture<'a>` over `KemPortReturn` = `Result<KemPortOutput, KemError>` from [`crate::port`] directly with zero per-function return wrapper, and omitting `Default` in production):
//!   - Named collaborator and signature aliases: `KemPortMember` (`Arc<dyn IKemPort>` over `IKemPort` from [`crate::port`]), `KemMemberMap` (`BTreeMap<KemIdentifier, KemPortMember>` keyed in deterministic ascending `Ord` and `wire_code` order over `KemIdentifier` from [`crate::declaration`], avoiding `HashMap` iteration variance), and `KemCallFn` (`for<'a> fn(&'a KemCallDeps, KemCallParams, KemCallPayload) -> KemPortCallFuture<'a>`).
//!   - `KemCallDeps` (`Clone`, `Send + Sync + 'static`; `{ pub members: KemMemberMap }`, holding solely the constructed `IKemPort` members that `call_kem` dispatches to), implementing deterministic secret-free `std::fmt::Debug` that renders only registered `KemIdentifier` keys in ascending `BTreeMap` order via `KemIdentifier::name` without requiring `Debug` on `dyn IKemPort`.
//!   - `KemCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: KemIdentifier, pub plan_params: KemStagePlanParams }` over `KemIdentifier` and `KemStagePlanParams` from [`crate::declaration`], pairing the selected member identifier with the stage's `KemOperation`, `IdentityScope` from [`protocol_products::credential_forms`], and `Option<DeliveryPurpose>` from [`protocol_products::delivery_statements`]).
//!   - `KemInvocationEnvelope` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`; `Fresh(KemPortInput)` over `KemPortInput` from [`crate::port`]):
//!     - Rationale: omits a key-only store-resume variant because every `kem-port` member declares `KemEffectPosture::PureInProcessZeroIrreversibleEffects` and `KemCrashRepetition::StatelessSafeRerun` with zero durable idempotency-store custody, making key-only resume unrepresentable at compile time while preserving the canonical `{ idempotency_key, envelope }` family-call payload shape.
//!     - Exposes `const fn operation(&self) -> KemOperation`, borrow-only `input_slot_forms(&self) -> KemInputSlotForms` (projecting received product form descriptors from `&KemPortInput` across [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`boundary_wrappers::single_use_wrapper`] without decoding or consuming any wrapper), and consuming `into_unconsumed_single_use(self) -> Option<KemUnconsumedInput>` over `KemUnconsumedInput` from [`crate::error`].
//!   - `KemCallPayload` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`; `{ pub idempotency_key: StageIdempotencyKey, pub envelope: KemInvocationEnvelope }` over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] and `KemInvocationEnvelope`).
//!   - Sole production family call function `call_kem<'a>(deps: &'a KemCallDeps, params: KemCallParams, payload: KemCallPayload) -> KemPortCallFuture<'a>`:
//!     - Verifies `params.identifier` is present in `deps.members` (refusing unselected members as `KemDisposition::PreEffectFailure` with `KemRefusalDetail::UnselectedIdentifier` while returning any single-use input unconsumed by move), runs pre-dispatch receipt acceptance via `accept_kem_forms` from [`crate::acceptance`] (refusing invalid operation-purpose pairs, operation-envelope mismatches, unsupported member scopes, `CD-08` `IdentityScope::Entitlement` `DeliveryPurpose::Grant` attempts, and mismatched input slot descriptors as `KemDisposition::ValueRefusal` with `KemRefusalDetail::ReceiptFormRefusal` and single-use move recovery), dispatches the matching `IKemPort` operation (`setup`, `issue`, `reissue`, `encapsulate`, or `decapsulate`), and surfaces `Ok(KemPortOutput)` or `Err(KemError)` intact.
//!     - Executes every invocation — across both pre-dispatch refusals and async `IKemPort` member invocations — inside a direct workspace `tracing` family-call boundary span attached across `KemPortCallFuture` via `tracing::Instrument::instrument` (holding zero non-`Send` span enter guard, zero lock guard, and zero borrowed cell across `.await`), carrying exclusively secret-free closed canonical identifiers and stage metadata:
//!       - `identifier`: `params.identifier.name()` (`KemIdentifier::name` from [`crate::declaration`]);
//!       - `operation`: `params.plan_params.operation.name()` (`KemOperation::name` from [`crate::declaration`], alongside envelope operation `payload.envelope.operation().name()`);
//!       - `identity_scope`: `params.plan_params.identity_scope.name()` (`IdentityScope::name` from [`protocol_products::credential_forms`]);
//!       - `delivery_purpose`: `params.plan_params.delivery_purpose.map(DeliveryPurpose::name)` (`DeliveryPurpose::name` from [`protocol_products::delivery_statements`], with zero `Debug` formatting);
//!       - `idempotency_key`: secret-free run correlation key (`payload.idempotency_key.correlation_id()`), stage scope (`payload.idempotency_key.scope_kind().name()`), stage identity digest (`payload.idempotency_key.stage_identity_digest()`), and caller-supplied `payload.idempotency_key.issued_at_unix_millis()` from `StageIdempotencyKey` in [`boundary_wrappers::idempotency_primitives`].
//!     - Emits one structured secret-free `tracing` outcome event inside that boundary span on every exit path (pre-dispatch unselected-member refusal, pre-dispatch stage/grant-scope or slot-form acceptance refusal, `IKemPort` member completion across all five operations, and `IKemPort` member error propagation) with zero raw secret bytes, zero single-use or public payload material, and zero opaque member-error payload dumps:
//!       - monotonic write-only telemetry duration (`#[cfg(not(target_arch = "wasm32"))]` `std::time::Instant::now().elapsed()` and `#[cfg(target_arch = "wasm32")]` zero-duration fallback, measured strictly for outcome-event telemetry without influencing any branch decision, return value, or error payload; rationale: `kem-port` is a pure in-process cryptographic family port whose `KemCallDeps` holds zero `clock-port` collaborator);
//!       - closed stage and correlation fields (`identifier`, `operation`, `identity_scope`, `delivery_purpose`, and `idempotency_key` metadata);
//!       - on `Ok(KemPortOutput)`, success outcome disposition metadata and closed emitted output product `*FormDescriptor::name` spellings for the completed operation (`ParameterSetFormDescriptor::name`, `IssuanceSecretFormDescriptor::name`, `ParameterSetDigestFormDescriptor::name`, `CredentialProductFormDescriptor::name`, `ReissueWitnessFormDescriptor::name`, `CapsuleFormDescriptor::name`, and `EncapsulatedKeyFormDescriptor::name` across [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], and [`protocol_products::capsule_and_key_forms`]);
//!       - on `Err(KemError)`, refusal/failure disposition metadata (`error.disposition().name()` via `KemDisposition::name`, `error.cause_kind().name()` via `KemErrorCauseKind::name`, optional `error.refusal_detail().map(|detail| detail.kind().name())` via `KemRefusalKind::name`, optional `expected_slot` via `KemInputSlot::name` on `KemRefusalDetail::ReceiptFormRefusal`, `error.has_unconsumed_single_use()`, and optional `error.unconsumed_single_use().map(|item| item.kind().name())` via `KemSingleUseProductKind::name` from [`crate::error`]).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Family-call builders, function mock, and concrete-independent deterministic `IKemPort` test member:
//!     - `KemCallDepsOverrides`, `build_kem_call_deps` (defaulting `members` across all seven `KemIdentifier::ALL` variants to `DeterministicTestKemMember::new(id)`), `KemCallParamsOverrides`, `build_kem_call_params` (defaulting to `KemIdentifier::C12MpCat5` and `KemOperation::Setup` under `IdentityScope::Asset`), `KemCallPayloadOverrides`, `build_kem_call_payload` (composing `build_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`] and `build_kem_setup_input` from [`crate::port`]), and standalone function mock `mock_call_kem` implementing `KemCallFn`.
//!     - Closed fault-injection identifier `TestKemFaultMode` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, exposing `ALL` in ascending `Ord` order and `const fn name(self) -> &'static str`; `Healthy`, `ReturnMemberValueRefusal`, `DropSingleUseOnRefusal`, `AdmitUnacceptedInput`, `CorruptEmittedOutputForm`, `MismatchDecapsulatedKey`, spellings `"healthy"`, `"return_member_value_refusal"`, `"drop_single_use_on_refusal"`, `"admit_unaccepted_input"`, `"corrupt_emitted_output_form"`, `"mismatch_decapsulated_key"`).
//!     - Thread-safe in-memory `DeterministicTestKemMember` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, constructed via `DeterministicTestKemMember::new(identifier: KemIdentifier)` and `DeterministicTestKemMember::with_fault_mode(identifier: KemIdentifier, fault_mode: TestKemFaultMode)` without adding any mock variant to `KemIdentifier`), implementing `IKemPort` over canonical `protocol-products` wrappers with pre-decode `accept_kem_forms`, `decode_receipt`, cross-slot `ParameterSetDigest` checks, single-use commit receipts, and pre-effect move recovery.
//!   - Multi-sample seeded `proptest` form generators (`proptest::strategy::BoxedStrategy<...>`):
//!     - Plan-parameter and identity-binding strategies: `arb_kem_identifier`, `arb_kem_stage_plan_params_for_member`, `arb_unaccepted_kem_stage_plan_params_for_member` (covering unsupported member `IdentityScope`s, invalid `(KemOperation, Option<DeliveryPurpose>)` pairs, and `CD-08` `(KemOperation::Reissue, IdentityScope::Entitlement, Some(DeliveryPurpose::Grant))`), and `arb_kem_identity_binding_for_member_scope` (covering `AssetDeployment` and capability-admitted `EvmUint256` and `ProtocolBytes64` `EntitlementToken` forms over [`protocol_products::deployment_identity`] and [`protocol_products::compatibility_suite`]).
//!     - Valid related-tuple input strategies (aligning shared `ParameterSetDigest` across multi-slot inputs on `Issue`, `Reissue`, and `Decapsulate` and covering `GroupIndex` bounds on `Encapsulate` over [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`boundary_wrappers::secret_wrapper`]): `arb_kem_setup_input`, `arb_kem_related_issue_input_for_form`, `arb_kem_related_reissue_input_for_form`, `arb_kem_encapsulate_input_for_form`, `arb_kem_related_decapsulate_input_for_form`, and `arb_kem_port_input_for_plan`.
//!     - Unaccepted-descriptor and malformed-encoding strategies: `arb_unaccepted_descriptor_kem_port_input_for_plan` (substituting non-accepted closed `*FormDescriptor` variants, cross-scope `KemIdentityBinding` arms, and `EntitlementIdFormDescriptor::ProtocolBytes64` on classical `Bb1*` members) and `arb_malformed_kem_port_input_for_plan` (composing `arb_malformed_*` product generators, non-`PublisherDerivationSeed` `SecretWrapper` seeds, and cross-slot `ParameterSetDigest` mismatches under accepted outer descriptors).
//!   - Persisted regression replay and reusable four-slot async producer and consumer contract test runners:
//!     - Closed case classification `KemContractCaseKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, exposing `ALL` and `const fn name(self) -> &'static str`; `ValidLifecycleAndRelatedTuples`, `UnsupportedScopeOrEntitlementGrant`, `UnacceptedSlotDescriptor`, `SingleUseWrapperByteBoundExtreme`, `MalformedProductEncoding`, `WrongPublisherSeedMaterialKind`, `CrossSlotParameterSetDigestMismatch`, spellings `"valid_lifecycle_and_related_tuples"`, `"unsupported_scope_or_entitlement_grant"`, `"unaccepted_slot_descriptor"`, `"single_use_wrapper_byte_bound_extreme"`, `"malformed_product_encoding"`, `"wrong_publisher_seed_material_kind"`, `"cross_slot_parameter_set_digest_mismatch"`).
//!     - Deterministic replay record `KemContractRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub case_kind: KemContractCaseKind, pub operation: KemOperation, pub identity_scope: IdentityScope, pub delivery_purpose: Option<DeliveryPurpose>, pub target_slot: Option<KemInputSlot>, pub sample_seed: u64, pub shrink_step: u32 }`, reconstructing fresh `!Clone` single-use products on each replay pass and shrinking failing `(sample_seed, shrink_step)` candidates synchronously without holding `!Send` `proptest` state across `.await` points), with `KemContractRegressionCaseOverrides` and `build_kem_contract_regression_case`.
//!     - Producer contract runner `run_kem_producer_contract<'a>(deps: &'a KemProducerContractDeps, params: KemProducerContractParams, payload: KemProducerContractPayload) -> KemProducerContractFuture<'a>` (`KemProducerContractReturn = Result<KemProducerContractSuccessReturn, KemProducerContractError>`, `KemProducerContractFuture<'a> = Pin<Box<dyn Future<Output = KemProducerContractReturn> + Send + 'a>>`, `KemProducerContractFn`, `mock_run_kem_producer_contract`):
//!       - `KemProducerContractDeps` (`{ pub member: KemPortMember }`, `Clone`, identifier-safe `Debug`, `Send + Sync + 'static`), `KemProducerContractParams` (`{ pub declaration: KemMemberDeclaration, pub cases_per_scope: u32, pub deterministic_seed: u64 }`), `KemProducerContractPayload` (`{ pub persisted_regressions: Vec<KemContractRegressionCase> }`, ordered replay sequence executed before new seeded cases where sequence order defines replay precedence and duplicate entries are permitted), `KemProducerContractSuccessReturn` (`{ pub identifier: KemIdentifier, pub replayed_regressions: u32, pub executed_cases: u32 }`), and `Overrides` plus `build_*` builders.
//!       - `KemProducerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, exposing `ALL` and `const fn name(self) -> &'static str`; `SetupEmitsConformingProducts`, `IssueEmitsConformingProductsAndRetainsSecret`, `ReissueEmitsConformingProductsAcrossUnboundedHops`, `EncapsulateEmitsSupplyIndependentCapsuleAndKey`, `DecapsulateAgreesAcrossIssuedAndReissuedCredentials`, spellings `"setup_emits_conforming_products"`, `"issue_emits_conforming_products_and_retains_secret"`, `"reissue_emits_conforming_products_across_unbounded_hops"`, `"encapsulate_emits_supply_independent_capsule_and_key"`, `"decapsulate_agrees_across_issued_and_reissued_credentials"`).
//!       - `KemProducerContractError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`):
//!         - Parameter, count, and acceptance variants: `ZeroCasesRequested { identifier: KemIdentifier }`, `ExecutionCountOverflow { identifier: KemIdentifier }`, and `AcceptanceComputationFailed { check: KemProducerContractCheck, refusal: KemCompositionRefusal }`.
//!         - Lifecycle, conformance, provenance, and key-agreement variants: `UnexpectedCallFailure { check: KemProducerContractCheck, disposition: KemDisposition, minimized_regression: Box<KemContractRegressionCase> }`, `OutputReceiptConformanceFailed { check: KemProducerContractCheck, output_slot: KemOutputSlot, minimized_regression: Box<KemContractRegressionCase> }`, `CrossSlotProvenanceViolation { check: KemProducerContractCheck, output_slot: KemOutputSlot, minimized_regression: Box<KemContractRegressionCase> }`, and `DecapsulatedKeyAgreementMismatch { check: KemProducerContractCheck, minimized_regression: Box<KemContractRegressionCase> }`.
//!     - Consumer contract runner `run_kem_consumer_contract<'a>(deps: &'a KemConsumerContractDeps, params: KemConsumerContractParams, payload: KemConsumerContractPayload) -> KemConsumerContractFuture<'a>` (`KemConsumerContractReturn = Result<KemConsumerContractSuccessReturn, KemConsumerContractError>`, `KemConsumerContractFuture<'a> = Pin<Box<dyn Future<Output = KemConsumerContractReturn> + Send + 'a>>`, `KemConsumerContractFn`, `mock_run_kem_consumer_contract`):
//!       - `KemConsumerContractDeps` (`{ pub member: KemPortMember }`, `Clone`, identifier-safe `Debug`, `Send + Sync + 'static`), `KemConsumerContractParams` (`{ pub declaration: KemMemberDeclaration, pub cases_per_check: u32, pub deterministic_seed: u64 }`), `KemConsumerContractPayload` (`{ pub persisted_regressions: Vec<KemContractRegressionCase> }`, ordered replay sequence executed before new seeded cases), `KemConsumerContractSuccessReturn` (`{ pub identifier: KemIdentifier, pub replayed_regressions: u32, pub executed_cases: u32 }`), and `Overrides` plus `build_*` builders.
//!       - `KemConsumerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, exposing `ALL` and `const fn name(self) -> &'static str`; `AcceptedFormsAndRelatedTuplesSucceed`, `UnsupportedScopeAndEntitlementGrantRefused`, `UnacceptedSlotDescriptorsRefusedWithRecovery`, `DeclaredByteBoundsEnforcedAtAndOutsideExtremes`, `MalformedEncodingsAndCrossSlotMismatchesRefusedWithRecovery`, spellings `"accepted_forms_and_related_tuples_succeed"`, `"unsupported_scope_and_entitlement_grant_refused"`, `"unaccepted_slot_descriptors_refused_with_recovery"`, `"declared_byte_bounds_enforced_at_and_outside_extremes"`, `"malformed_encodings_and_cross_slot_mismatches_refused_with_recovery"`).
//!       - `KemConsumerContractError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`):
//!         - Parameter, count, and accepted-tuple variants: `ZeroCasesRequested { identifier: KemIdentifier }`, `ExecutionCountOverflow { identifier: KemIdentifier }`, and `AcceptedTupleRejected { check: KemConsumerContractCheck, disposition: KemDisposition, minimized_regression: Box<KemContractRegressionCase> }`.
//!         - Refusal, bound-extreme, disposition, and single-use recovery variants: `UnacceptedFormOrGrantAdmitted { check: KemConsumerContractCheck, minimized_regression: Box<KemContractRegressionCase> }`, `BoundExtremeViolation { check: KemConsumerContractCheck, minimized_regression: Box<KemContractRegressionCase> }`, `MalformedOrCrossSlotMismatchAdmitted { check: KemConsumerContractCheck, minimized_regression: Box<KemContractRegressionCase> }`, `UnexpectedFailureDisposition { check: KemConsumerContractCheck, expected: KemDisposition, actual: KemDisposition, minimized_regression: Box<KemContractRegressionCase> }`, and `SingleUseInputNotRecoveredOnRefusal { check: KemConsumerContractCheck, operation: KemOperation, minimized_regression: Box<KemContractRegressionCase> }`.
//! - In `#[cfg(test)]` instrumentation verification:
//!   - Every `call_kem` boundary-span (`"kem_port.call"`, target prefix `"kem_port::call"`), `.await`-suspension span-release, and structured outcome-event test arms `telemetry_capture::capture::arm` directly on the calling thread with bounded `ArmCaptureParams` (`targets: vec!["kem_port::call".to_owned()]`, bounded `max_records`), drives `call_kem` on that thread, inspects `CaptureGuard::{spans, events, snapshot, finish}`, and asserts directly on `telemetry_capture::capture::{CapturedTelemetry, RecordedSpan, RecordedEvent}` with zero local `tracing::Subscriber` implementation, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture-wrapper harness, and zero retries, warm-up calls, `std::thread::yield_now()` yields, sleeps, or serialization locks.
//!
//! Branches (`KemCallDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY`:
//!   Condition: `KemCallDeps` is formatted through `std::fmt::Debug` across empty or populated `KemMemberMap` instances.
//!   Decision: iterates `self.members.keys()` in ascending `BTreeMap` order and renders only canonical `KemIdentifier::name` spellings without reading or requiring `Debug` on `dyn IKemPort` member instances.
//!   Dependency: `BTreeMap::keys`, `KemIdentifier::name` from [`crate::declaration`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes deterministic secret-free identifier-only diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`KemInvocationEnvelope::operation`, `KemInvocationEnvelope::input_slot_forms`, `KemInvocationEnvelope::into_unconsumed_single_use`, and `#[cfg(any(test, feature = "test-support"))]` `KemInvocationEnvelope::eq` and `KemCallPayload::eq`):
//! - `BRANCH-ENVELOPE-OPERATION-AND-INPUT-SLOT-PROJECTIONS`:
//!   Condition: `KemInvocationEnvelope::Fresh(input)` is queried via `operation(&self)` or `input_slot_forms(&self)` across all five `KemPortInput` variants (`Setup`, `Issue`, `Reissue`, `Encapsulate`, `Decapsulate`) and both `KemIdentityBinding` arms (`AssetDeployment`, `EntitlementToken`).
//!   Decision: exhaustive `match` maps each `KemPortInput` variant onto its `KemOperation` and projects received product form descriptors (`form_descriptor()` and `IdentityScope::to_single_use_scope` on `Reissue` `source_credential`) into the corresponding `KemInputSlotForms` variant without decoding or consuming any wrapper.
//!   Dependency: product `form_descriptor` accessors across [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], and [`protocol_products::capsule_and_key_forms`], and `IdentityScope::to_single_use_scope` over [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns the matching `KemOperation` or `KemInputSlotForms`.
//! - `BRANCH-ENVELOPE-EXTRACT-SINGLE-USE-PRESENT`:
//!   Condition: `into_unconsumed_single_use(self)` is called on `KemInvocationEnvelope::Fresh(KemPortInput::Issue(input))` or `KemInvocationEnvelope::Fresh(KemPortInput::Reissue(input))`.
//!   Decision: exhaustive `match` moves `input.issuance_secret` into `KemUnconsumedInput::IssuanceSecret` on `Issue` and `input.source_credential` into `KemUnconsumedInput::Credential` on `Reissue` without copying secret bytes.
//!   Dependency: none.
//!   Outcome: returns `Some(KemUnconsumedInput)` preserving single-use custody by move.
//! - `BRANCH-ENVELOPE-EXTRACT-SINGLE-USE-NONE`:
//!   Condition: `into_unconsumed_single_use(self)` is called on `KemInvocationEnvelope::Fresh(KemPortInput::Setup(_))`, `Encapsulate(_)`, or `Decapsulate(_)`.
//!   Decision: exhaustive `match` identifies zero single-use product inputs on `Setup`, `Encapsulate`, and `Decapsulate` (`Decapsulate` taking multi-use `CredentialProduct`).
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-ENVELOPE-AND-PAYLOAD-TEST-EQUALITY`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `PartialEq::eq` compares two `KemInvocationEnvelope` values or two `KemCallPayload` values.
//!   Decision: compares `StageIdempotencyKey` equality and delegates inner `KemPortInput` comparison to `KemPortInput`'s `#[cfg(any(test, feature = "test-support"))]` constant-time-backed `PartialEq`.
//!   Dependency: `StageIdempotencyKey::eq` from [`boundary_wrappers::idempotency_primitives`] and `KemPortInput::eq` from [`crate::port`].
//!   Outcome: returns `true` if and only if `idempotency_key` and `envelope` compare equal, and `false` otherwise.
//!
//! Branches (`call_kem`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`:
//!   Condition: `deps.members.get(&params.identifier)` returns `None`.
//!   Decision: enters the secret-free `call_kem` `tracing` boundary span (recording canonical `identifier`, `operation`, `identity_scope`, `delivery_purpose`, and `idempotency_key` metadata with zero raw secret bytes or payload material), refuses family dispatch before invoking any member, extracts any move-only single-use `IssuanceSecretProduct` or `SingleUseCredentialProduct` from `payload.envelope` via `KemInvocationEnvelope::into_unconsumed_single_use`, and emits a structured secret-free `tracing` refusal event inside that span recording telemetry duration, `KemDisposition::PreEffectFailure`, `KemRefusalKind::UnselectedIdentifier`, and optional single-use recovery-kind metadata.
//!   Dependency: `BTreeMap::get`, `KemIdentifier::name` and `KemOperation::name` from [`crate::declaration`], `IdentityScope::name` from [`protocol_products::credential_forms`], `DeliveryPurpose::name` from [`protocol_products::delivery_statements`], `StageIdempotencyKey` and `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], `KemInvocationEnvelope::operation`, `KemInvocationEnvelope::into_unconsumed_single_use`, `KemError::from_unselected_identifier` and failure-classification `.name()` accessors from [`crate::error`], and `tracing` span/event plus `tracing::Instrument::instrument`.
//!   Outcome: emits the structured secret-free `tracing` refusal event inside the `call_kem` boundary span (whose `#[cfg(test)]` span and outcome-event assertions capture directly through `telemetry_capture::capture::arm`) and returns an instrumented `KemPortCallFuture` resolving directly to `Err(KemError)` (`KemDisposition::PreEffectFailure`, `KemRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, carrying any unconsumed single-use input intact by move).
//! - `BRANCH-CALL-STAGE-OR-GRANT-SCOPE-REFUSAL@v2`:
//!   Condition: `params.identifier` is present in `deps.members`, and `params.identifier.canonical_declaration()` or `accept_kem_forms` (with `suite_expectations: None` and `single_use_input_form: None` over `payload.envelope.input_slot_forms()`) refuses stage-level plan parameters (`InvalidOperationDeliveryPurpose`), operation-envelope disagreement (`OperationInputSlotsDisagreement`), unsupported member `IdentityScope` (`Declaration`), or holder-assisted `DeliveryPurpose::Grant` under `IdentityScope::Entitlement` (`HolderAssistedGrantUnderEntitlementScope`, `CD-08@v2`).
//!   Decision: inside the secret-free `call_kem` `tracing` boundary span, exhaustive `match` over all twenty-five closed `KemCompositionRefusal` variants classifies stage-level and `CD-08@v2` grant-scope refusals with `expected_slot: None` before invoking `IKemPort`, recovers any move-only single-use input via `payload.envelope.into_unconsumed_single_use()`, and emits a structured secret-free `tracing` refusal event recording telemetry duration, `KemDisposition::ValueRefusal`, `KemRefusalKind::ReceiptFormRefusal` (`expected_slot: None`), and optional single-use recovery-kind metadata.
//!   Dependency: `KemIdentifier::canonical_declaration`, `KemIdentifier::name`, and `KemOperation::name` from [`crate::declaration`], `IdentityScope::name` from [`protocol_products::credential_forms`], `DeliveryPurpose::name` from [`protocol_products::delivery_statements`], `StageIdempotencyKey` and `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], `accept_kem_forms` from [`crate::acceptance`], `KemInvocationEnvelope::operation`, `KemInvocationEnvelope::input_slot_forms`, `KemInvocationEnvelope::into_unconsumed_single_use`, `KemError::from_receipt_form_refusal` and failure-classification `.name()` accessors from [`crate::error`], and `tracing` span/event plus `tracing::Instrument::instrument`.
//!   Outcome: emits the structured secret-free `tracing` refusal event inside the `call_kem` boundary span (whose `#[cfg(test)]` span and outcome-event assertions capture directly through `telemetry_capture::capture::arm`) and returns an instrumented `KemPortCallFuture` resolving directly to `Err(KemError)` (`KemDisposition::ValueRefusal`, `KemRefusalDetail::ReceiptFormRefusal { operation: params.plan_params.operation, expected_slot: None }`, carrying any unconsumed single-use input intact by move).
//! - `BRANCH-CALL-SLOT-FORM-REFUSAL@v2`:
//!   Condition: `params.identifier` is present in `deps.members`, stage-level plan parameters, member scope, and `CD-08@v2` grant posture pass, and `accept_kem_forms` refuses an individual input slot's received form descriptor (`ParameterSet`, `IssuanceSecret`, `SourceCredential`, `Credential`, `Capsule`, or `IdentityBinding`).
//!   Decision: inside the secret-free `call_kem` `tracing` boundary span, exhaustive `match` over `KemCompositionRefusal` extracts `Some(slot)` for the offending `KemInputSlot` before invoking `IKemPort`, recovers any move-only single-use input via `payload.envelope.into_unconsumed_single_use()`, and emits a structured secret-free `tracing` refusal event recording telemetry duration, `KemDisposition::ValueRefusal`, `KemRefusalKind::ReceiptFormRefusal`, `slot.name()`, and optional single-use recovery-kind metadata.
//!   Dependency: `KemIdentifier::canonical_declaration`, `KemIdentifier::name`, `KemOperation::name`, and `KemInputSlot::name` from [`crate::declaration`], `IdentityScope::name` from [`protocol_products::credential_forms`], `DeliveryPurpose::name` from [`protocol_products::delivery_statements`], `StageIdempotencyKey` and `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], `accept_kem_forms` from [`crate::acceptance`], `KemInvocationEnvelope::operation`, `KemInvocationEnvelope::input_slot_forms`, `KemInvocationEnvelope::into_unconsumed_single_use`, `KemError::from_receipt_form_refusal` and failure-classification `.name()` accessors from [`crate::error`], and `tracing` span/event plus `tracing::Instrument::instrument`.
//!   Outcome: emits the structured secret-free `tracing` refusal event inside the `call_kem` boundary span (whose `#[cfg(test)]` span and outcome-event assertions capture directly through `telemetry_capture::capture::arm`) and returns an instrumented `KemPortCallFuture` resolving directly to `Err(KemError)` (`KemDisposition::ValueRefusal`, `KemRefusalDetail::ReceiptFormRefusal { operation: params.plan_params.operation, expected_slot: Some(slot) }`, carrying any unconsumed single-use input intact by move).
//! - `BRANCH-CALL-DISPATCH-SETUP@v2`:
//!   Condition: `params.identifier` is selected in `deps.members`, pre-dispatch `accept_kem_forms` succeeds, `payload.envelope` is `KemInvocationEnvelope::Fresh(KemPortInput::Setup(input))`, and the selected member's `IKemPort::setup` resolves to `Ok(output)`.
//!   Decision: forwards `KemSetupParams { plan_params: params.plan_params }` and `KemSetupPayload { idempotency_key: payload.idempotency_key, input }` to `IKemPort::setup` inside the `tracing::Instrument::instrument`-attached `call_kem` boundary span (`CR-08@v2`), and on `Ok(output)` emits a structured secret-free `tracing` success event recording telemetry duration, success disposition, and emitted `ParameterSetFormDescriptor::name`, `IssuanceSecretFormDescriptor::name`, and `ParameterSetDigestFormDescriptor::name` spellings with zero raw secret or seed bytes.
//!   Dependency: `IKemPort::setup` from [`crate::port`], `KemIdentifier::name` and `KemOperation::name` from [`crate::declaration`], `IdentityScope::name`, `ParameterSetFormDescriptor::name`, and `IssuanceSecretFormDescriptor::name` from [`protocol_products::credential_forms`], `ParameterSetDigestFormDescriptor::name` from [`protocol_products::deployment_identity`], `StageIdempotencyKey` and `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], and `tracing` span/event plus `tracing::Instrument::instrument`.
//!   Outcome: emits the structured secret-free `tracing` success event inside the `call_kem` boundary span (whose `#[cfg(test)]` span and outcome-event assertions capture directly through `telemetry_capture::capture::arm`) and resolves to `Ok(KemPortOutput::Setup(output))`.
//! - `BRANCH-CALL-DISPATCH-ISSUE@v2`:
//!   Condition: `params.identifier` is selected in `deps.members`, pre-dispatch `accept_kem_forms` succeeds (`DeliveryPurpose::Mint` or `Replacement`), `payload.envelope` is `KemInvocationEnvelope::Fresh(KemPortInput::Issue(input))`, and the selected member's `IKemPort::issue` resolves to `Ok(output)`.
//!   Decision: forwards `KemIssueParams { plan_params: params.plan_params }` and `KemIssuePayload { idempotency_key: payload.idempotency_key, input }` by move to `IKemPort::issue` inside the `tracing::Instrument::instrument`-attached `call_kem` boundary span (`CR-08@v2`, `CD-08@v2`), and on `Ok(output)` emits a structured secret-free `tracing` success event recording telemetry duration, success disposition, and emitted `IssuanceSecretFormDescriptor::name`, `CredentialProductFormDescriptor::name`, and `ReissueWitnessFormDescriptor::name` spellings with zero raw secret, credential, or witness bytes.
//!   Dependency: `IKemPort::issue` from [`crate::port`], `KemIdentifier::name` and `KemOperation::name` from [`crate::declaration`], `IdentityScope::name`, `IssuanceSecretFormDescriptor::name`, `CredentialProductFormDescriptor::name`, and `ReissueWitnessFormDescriptor::name` from [`protocol_products::credential_forms`], `DeliveryPurpose::name` from [`protocol_products::delivery_statements`], `StageIdempotencyKey` and `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], and `tracing` span/event plus `tracing::Instrument::instrument`.
//!   Outcome: emits the structured secret-free `tracing` success event inside the `call_kem` boundary span (whose `#[cfg(test)]` span and outcome-event assertions capture directly through `telemetry_capture::capture::arm`) and resolves to `Ok(KemPortOutput::Issue(output))`.
//! - `BRANCH-CALL-DISPATCH-REISSUE@v2`:
//!   Condition: `params.identifier` is selected in `deps.members`, pre-dispatch `accept_kem_forms` succeeds (`DeliveryPurpose::Resale` under `IdentityScope::Asset` or `Entitlement`, or `DeliveryPurpose::Grant` under `IdentityScope::Asset` per `CD-08@v2`), `payload.envelope` is `KemInvocationEnvelope::Fresh(KemPortInput::Reissue(input))`, and the selected member's `IKemPort::reissue` resolves to `Ok(output)`.
//!   Decision: forwards `KemReissueParams { plan_params: params.plan_params }` and `KemReissuePayload { idempotency_key: payload.idempotency_key, input }` by move to `IKemPort::reissue` inside the `tracing::Instrument::instrument`-attached `call_kem` boundary span (`CR-08@v2`, `CD-08@v2`), and on `Ok(output)` emits a structured secret-free `tracing` success event recording telemetry duration, success disposition, and emitted `CredentialProductFormDescriptor::name` and `ReissueWitnessFormDescriptor::name` spellings with zero raw credential or witness bytes.
//!   Dependency: `IKemPort::reissue` from [`crate::port`], `KemIdentifier::name` and `KemOperation::name` from [`crate::declaration`], `IdentityScope::name`, `CredentialProductFormDescriptor::name`, and `ReissueWitnessFormDescriptor::name` from [`protocol_products::credential_forms`], `DeliveryPurpose::name` from [`protocol_products::delivery_statements`], `StageIdempotencyKey` and `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], and `tracing` span/event plus `tracing::Instrument::instrument`.
//!   Outcome: emits the structured secret-free `tracing` success event inside the `call_kem` boundary span (whose `#[cfg(test)]` span and outcome-event assertions capture directly through `telemetry_capture::capture::arm`) and resolves to `Ok(KemPortOutput::Reissue(output))`.
//! - `BRANCH-CALL-DISPATCH-ENCAPSULATE@v2`:
//!   Condition: `params.identifier` is selected in `deps.members`, pre-dispatch `accept_kem_forms` succeeds, `payload.envelope` is `KemInvocationEnvelope::Fresh(KemPortInput::Encapsulate(input))`, and the selected member's `IKemPort::encapsulate` resolves to `Ok(output)`.
//!   Decision: forwards `KemEncapsulateParams { plan_params: params.plan_params }` and `KemEncapsulatePayload { idempotency_key: payload.idempotency_key, input }` to `IKemPort::encapsulate` inside the `tracing::Instrument::instrument`-attached `call_kem` boundary span (`CR-08@v2`), and on `Ok(output)` emits a structured secret-free `tracing` success event recording telemetry duration, success disposition, and emitted `CapsuleFormDescriptor::name` and `EncapsulatedKeyFormDescriptor::name` spellings with zero raw seed, capsule, or key bytes.
//!   Dependency: `IKemPort::encapsulate` from [`crate::port`], `KemIdentifier::name` and `KemOperation::name` from [`crate::declaration`], `IdentityScope::name` from [`protocol_products::credential_forms`], `CapsuleFormDescriptor::name` and `EncapsulatedKeyFormDescriptor::name` from [`protocol_products::capsule_and_key_forms`], `StageIdempotencyKey` and `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], and `tracing` span/event plus `tracing::Instrument::instrument`.
//!   Outcome: emits the structured secret-free `tracing` success event inside the `call_kem` boundary span (whose `#[cfg(test)]` span and outcome-event assertions capture directly through `telemetry_capture::capture::arm`) and resolves to `Ok(KemPortOutput::Encapsulate(output))`.
//! - `BRANCH-CALL-DISPATCH-DECAPSULATE@v2`:
//!   Condition: `params.identifier` is selected in `deps.members`, pre-dispatch `accept_kem_forms` succeeds, `payload.envelope` is `KemInvocationEnvelope::Fresh(KemPortInput::Decapsulate(input))`, and the selected member's `IKemPort::decapsulate` resolves to `Ok(output)`.
//!   Decision: forwards `KemDecapsulateParams { plan_params: params.plan_params }` and `KemDecapsulatePayload { idempotency_key: payload.idempotency_key, input }` to `IKemPort::decapsulate` inside the `tracing::Instrument::instrument`-attached `call_kem` boundary span (`CR-08@v2`), and on `Ok(output)` emits a structured secret-free `tracing` success event recording telemetry duration, success disposition, and emitted `EncapsulatedKeyFormDescriptor::name` spelling with zero raw credential, capsule, or key bytes.
//!   Dependency: `IKemPort::decapsulate` from [`crate::port`], `KemIdentifier::name` and `KemOperation::name` from [`crate::declaration`], `IdentityScope::name` from [`protocol_products::credential_forms`], `EncapsulatedKeyFormDescriptor::name` from [`protocol_products::capsule_and_key_forms`], `StageIdempotencyKey` and `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], and `tracing` span/event plus `tracing::Instrument::instrument`.
//!   Outcome: emits the structured secret-free `tracing` success event inside the `call_kem` boundary span (whose `#[cfg(test)]` span and outcome-event assertions capture directly through `telemetry_capture::capture::arm`) and resolves to `Ok(KemPortOutput::Decapsulate(output))`.
//! - `BRANCH-CALL-PROPAGATE-MEMBER-ERROR@v2`:
//!   Condition: `params.identifier` is selected in `deps.members`, pre-dispatch `accept_kem_forms` succeeds, and the dispatched `IKemPort` operation (`setup`, `issue`, `reissue`, `encapsulate`, or `decapsulate`) resolves to `Err(error)`.
//!   Decision: inside the `tracing::Instrument::instrument`-attached `call_kem` boundary span, emits a structured secret-free `tracing` failure event recording telemetry duration, `error.disposition().name()`, `error.cause_kind().name()`, optional `error.refusal_detail().map(|detail| detail.kind().name())`, optional `expected_slot` via `KemInputSlot::name`, `error.has_unconsumed_single_use()`, and optional `error.unconsumed_single_use().map(|item| item.kind().name())` without formatting opaque member error payloads or raw secret bytes, and surfaces `error` unchanged without wrapping, rewriting, or dropping its `KemDisposition`, opaque member error source (`std::error::Error::source` and `downcast_member_source_ref`), or move-recovered `KemUnconsumedInput`.
//!   Dependency: `IKemPort` operation on the selected member from [`crate::port`], `KemIdentifier::name`, `KemOperation::name`, and `KemInputSlot::name` from [`crate::declaration`], `IdentityScope::name` from [`protocol_products::credential_forms`], `DeliveryPurpose::name` from [`protocol_products::delivery_statements`], `StageIdempotencyKey` and `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], `KemError` non-consuming classification accessors (`disposition`, `cause_kind`, `refusal_detail`, `has_unconsumed_single_use`, `unconsumed_single_use`) from [`crate::error`], and `tracing` span/event plus `tracing::Instrument::instrument`.
//!   Outcome: emits the structured secret-free `tracing` failure event inside the `call_kem` boundary span (whose `#[cfg(test)]` span and outcome-event assertions capture directly through `telemetry_capture::capture::arm`) and resolves to `Err(error)` unchanged.
//!
//! Branches (`arb_*`, `arb_unaccepted_*`, `arb_malformed_*`, `run_kem_producer_contract`, `run_kem_consumer_contract`, and `test-support` diagnostics, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-SUPPORT-FORM-GENERATORS`:
//!   Condition: caller requests a valid multi-sample `proptest` strategy (`arb_kem_identifier`, `arb_kem_stage_plan_params_for_member`, `arb_kem_identity_binding_for_member_scope`, `arb_kem_setup_input`, `arb_kem_related_issue_input_for_form`, `arb_kem_related_reissue_input_for_form`, `arb_kem_encapsulate_input_for_form`, `arb_kem_related_decapsulate_input_for_form`, `arb_kem_port_input_for_plan`) or an unaccepted/malformed strategy (`arb_unaccepted_kem_stage_plan_params_for_member`, `arb_unaccepted_descriptor_kem_port_input_for_plan`, `arb_malformed_kem_port_input_for_plan`).
//!   Decision: composes boundary-extreme and seeded interior strategies from [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`boundary_wrappers::secret_wrapper`], aligning shared `ParameterSetDigest` across related `Issue`, `Reissue`, and `Decapsulate` tuples on valid strategies and injecting unsupported scopes, `CD-08` entitlement-scope grants, foreign slot descriptors, malformed product encodings, wrong-`SecretMaterialKind` seeds, and cross-slot digest mismatches on negative strategies.
//!   Dependency: `arb_*` and `arb_malformed_*` strategies across [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], and [`protocol_products::capsule_and_key_forms`], `GroupIndex::try_new` from [`protocol_products::piece_geometry`], and `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `BoxedStrategy<...>` emitting valid related KEM inputs accepted by `accept_kem_forms` or shrinking unaccepted and malformed KEM inputs refused as `KemDisposition::ValueRefusal`.
//! - `BRANCH-PRODUCER-CONTRACT-ZERO-CASES-OR-OVERFLOW`:
//!   Condition: `run_kem_producer_contract` is invoked with `params.cases_per_scope == 0`, or checked `u32::checked_add` overflows `replayed_regressions` or `executed_cases`.
//!   Decision: refuses vacuous zero-case runs and arithmetic counter overflow fail-closed without bare integer addition.
//!   Dependency: `u32::checked_add` and `KemMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: resolves to `Err(KemProducerContractError::ZeroCasesRequested { identifier })` or `Err(KemProducerContractError::ExecutionCountOverflow { identifier })`.
//! - `BRANCH-PRODUCER-CONTRACT-VIOLATION`:
//!   Condition: persisted regression replay (executed ahead of new seeded cases) or seeded lifecycle execution in `run_kem_producer_contract` encounters an `accept_kem_forms` computation error, an unexpected `call_kem` failure, an emitted output failing its `protocol-products` `decode_receipt` conformance check, a single-use commit-mode / secret custody-class / cross-slot `ParameterSetDigest` provenance violation, or a shared-key mismatch between `Encapsulate` and `Issue` or multi-hop `Reissue` `Decapsulate`.
//!   Decision: deterministically shrinks the failing `(sample_seed, shrink_step)` into a minimal `KemContractRegressionCase` synchronously without holding `!Send` state across `.await` points and reports the violated `KemProducerContractCheck`.
//!   Dependency: `call_kem`, `accept_kem_forms` from [`crate::acceptance`], and product `decode_receipt` and `expose_for_custody` checks across [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], and [`protocol_products::capsule_and_key_forms`].
//!   Outcome: resolves to `Err(KemProducerContractError)`.
//! - `BRANCH-PRODUCER-CONTRACT-SUCCESS`:
//!   Condition: every replayed `KemContractRegressionCase` and every seeded lifecycle case across all supported `IdentityScope`s, `DeliveryPurpose`s (`Mint`, `Replacement`, `Resale`, and `IdentityScope::Asset` `Grant` per `CD-08`), multi-hop `Reissue` chains (`R09`), and `O(1)` `Encapsulate` and `Decapsulate` rounds (`R01`, `CR-08`) passes `call_kem`, `decode_receipt`, custody-class, provenance, and constant-time key-agreement checks.
//!   Decision: tallies `replayed_regressions` and `executed_cases` via checked `u32::checked_add`.
//!   Dependency: `call_kem`, `accept_kem_forms` from [`crate::acceptance`], and product `decode_receipt` checks across [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], and [`protocol_products::capsule_and_key_forms`].
//!   Outcome: resolves to `Ok(KemProducerContractSuccessReturn { identifier, replayed_regressions, executed_cases })`.
//! - `BRANCH-CONSUMER-CONTRACT-ZERO-CASES-OR-OVERFLOW`:
//!   Condition: `run_kem_consumer_contract` is invoked with `params.cases_per_check == 0`, or checked `u32::checked_add` overflows `replayed_regressions` or `executed_cases`.
//!   Decision: refuses vacuous zero-case runs and arithmetic counter overflow fail-closed without bare integer addition.
//!   Dependency: `u32::checked_add` and `KemMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: resolves to `Err(KemConsumerContractError::ZeroCasesRequested { identifier })` or `Err(KemConsumerContractError::ExecutionCountOverflow { identifier })`.
//! - `BRANCH-CONSUMER-CONTRACT-VIOLATION`:
//!   Condition: persisted regression replay (executed ahead of new seeded cases) or seeded execution in `run_kem_consumer_contract` observes a rejected accepted related tuple, an admitted unsupported `IdentityScope` or `CD-08` `IdentityScope::Entitlement` `DeliveryPurpose::Grant`, an admitted unaccepted closed slot `*FormDescriptor` variant, a violated `MIN_SECRET_BYTE_LENGTH` / `max_encoded_bytes` boundary or `max_encoded_bytes + 1` out-of-bounds single-use wrapper check, an admitted malformed encoding / wrong-`SecretMaterialKind` seed / cross-slot `ParameterSetDigest` mismatch, a failure disposition other than `KemDisposition::ValueRefusal`, or a missing or altered move-recovered `KemUnconsumedInput` on `Issue` or `Reissue` refusal.
//!   Decision: deterministically shrinks the failing `(sample_seed, shrink_step)` into a minimal `KemContractRegressionCase` synchronously without holding `!Send` state across `.await` points and reports the violated `KemConsumerContractCheck`.
//!   Dependency: `IKemPort` methods from [`crate::port`], `accept_kem_forms` from [`crate::acceptance`], `KemError::disposition` and `KemError::into_unconsumed_single_use` from [`crate::error`], and `arb_*` / `arb_malformed_*` generators.
//!   Outcome: resolves to `Err(KemConsumerContractError)`.
//! - `BRANCH-CONSUMER-CONTRACT-SUCCESS`:
//!   Condition: every replayed `KemContractRegressionCase` and every seeded check case across accepted related tuples, unsupported scopes and `CD-08` entitlement-scope grant refusals, unaccepted closed slot descriptors, exact boundary and out-of-bounds single-use byte lengths, and malformed encodings / cross-slot digest mismatches satisfies all consumer contract assertions including `KemDisposition::ValueRefusal` and constant-time-equal single-use input move recovery.
//!   Decision: tallies `replayed_regressions` and `executed_cases` via checked `u32::checked_add`.
//!   Dependency: `IKemPort` methods from [`crate::port`], `accept_kem_forms` from [`crate::acceptance`], and `KemError` inspection and move-recovery methods from [`crate::error`].
//!   Outcome: resolves to `Ok(KemConsumerContractSuccessReturn { identifier, replayed_regressions, executed_cases })`.
//! - `BRANCH-TEST-SUPPORT-IDENTIFIER-SPELLING-DISPLAY-AND-ERROR-FMT`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, any variant of `TestKemFaultMode`, `KemContractCaseKind`, `KemProducerContractCheck`, or `KemConsumerContractCheck` is queried via `name(self)` or `std::fmt::Display::fmt`, `KemProducerContractDeps` or `KemConsumerContractDeps` is formatted via `std::fmt::Debug::fmt`, or `KemProducerContractError` / `KemConsumerContractError` is formatted via `std::fmt::Display::fmt` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` maps each closed identifier to its distinct canonical lowercase snake-case `&'static str` spelling, renders secret-free diagnostics from canonical `name()` spellings without reading `dyn IKemPort` internals or raw secret bytes, and surfaces `Some(refusal)` on `KemProducerContractError::AcceptanceComputationFailed { refusal, .. }` and `None` on every other contract-error variant.
//!   Dependency: `<Identifier>::name` across [`crate::declaration`], [`crate::error`], [`protocol_products::credential_forms`], and [`protocol_products::delivery_statements`], and `KemCompositionRefusal::fmt` from [`crate::acceptance`].
//!   Outcome: returns canonical `&'static str`, `std::fmt::Result`, or `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (canonical closed-set ordering across `KemCallParams` and `#[cfg(any(test, feature = "test-support"))]` `TestKemFaultMode`, `KemContractCaseKind`, `KemProducerContractCheck`, `KemConsumerContractCheck`, and `KemContractRegressionCase`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `KemCallParams` or, under `#[cfg(any(test, feature = "test-support"))]`, values of `TestKemFaultMode`, `KemContractCaseKind`, `KemProducerContractCheck`, `KemConsumerContractCheck`, or `KemContractRegressionCase` are compared via `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration order matching its `ALL` slice and orders composite records deterministically by declared field order.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod envelope_and_deps;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_test_support;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_contract_checks;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_contract_lifecycle;
#[cfg(any(test, feature = "test-support"))]
mod mock_diagnostics;
#[cfg(any(test, feature = "test-support"))]
mod mock_generators;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed_generators;
#[cfg(any(test, feature = "test-support"))]
mod mock_member;
#[cfg(any(test, feature = "test-support"))]
mod mock_member_capsule;
#[cfg(any(test, feature = "test-support"))]
mod mock_member_port;
#[cfg(any(test, feature = "test-support"))]
mod mock_negative_generators;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_contract_lifecycle;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_consumer_and_diagnostics;
#[cfg(test)]
mod test_consumer_strict_provenance;
#[cfg(test)]
mod test_contracts_and_generators;
#[cfg(test)]
mod test_dispatch;
#[cfg(test)]
mod test_dispatch_capsule_and_suspension;
#[cfg(test)]
mod test_refusals;
#[cfg(test)]
mod test_slot_and_member_errors;
#[cfg(test)]
mod test_telemetry;

#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    DeterministicTestKemMember, KemConsumerContractCheck, KemConsumerContractDeps,
    KemConsumerContractError, KemConsumerContractFn, KemConsumerContractFuture,
    KemConsumerContractParams, KemConsumerContractPayload, KemConsumerContractReturn,
    KemConsumerContractSuccessReturn, KemContractCaseKind, KemContractRegressionCase,
    KemProducerContractCheck, KemProducerContractDeps, KemProducerContractError,
    KemProducerContractFn, KemProducerContractFuture, KemProducerContractParams,
    KemProducerContractPayload, KemProducerContractReturn, KemProducerContractSuccessReturn,
    TestKemFaultMode,
};
pub use self::interface::{
    KemCallDeps, KemCallFn, KemCallParams, KemCallPayload, KemInvocationEnvelope, KemMemberMap,
    KemPortMember,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    KemCallDepsOverrides, KemCallParamsOverrides, KemCallPayloadOverrides,
    KemConsumerContractDepsOverrides, KemConsumerContractParamsOverrides,
    KemConsumerContractPayloadOverrides, KemConsumerContractSuccessReturnOverrides,
    KemContractRegressionCaseOverrides, KemProducerContractDepsOverrides,
    KemProducerContractParamsOverrides, KemProducerContractPayloadOverrides,
    KemProducerContractSuccessReturnOverrides, build_kem_call_deps, build_kem_call_params,
    build_kem_call_payload, build_kem_consumer_contract_deps, build_kem_consumer_contract_params,
    build_kem_consumer_contract_payload, build_kem_consumer_contract_success_return,
    build_kem_contract_regression_case, build_kem_producer_contract_deps,
    build_kem_producer_contract_params, build_kem_producer_contract_payload,
    build_kem_producer_contract_success_return, mock_call_kem, mock_run_kem_consumer_contract,
    mock_run_kem_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_consumer_contract::run_kem_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_generators::{
    arb_kem_encapsulate_input_for_form, arb_kem_identifier,
    arb_kem_identity_binding_for_member_scope, arb_kem_port_input_for_plan,
    arb_kem_related_decapsulate_input_for_form, arb_kem_related_issue_input_for_form,
    arb_kem_related_reissue_input_for_form, arb_kem_setup_input,
    arb_kem_stage_plan_params_for_member, arb_unaccepted_kem_stage_plan_params_for_member,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed_generators::arb_malformed_kem_port_input_for_plan;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_negative_generators::arb_unaccepted_descriptor_kem_port_input_for_plan;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_producer_contract::run_kem_producer_contract;

use tracing::Instrument;

use self::envelope_and_deps::{KemCallTelemetryContext, TelemetryTimer, execute_call_kem_inner};
use crate::port::KemPortCallFuture;

/// Routes a credential key-encapsulation invocation through deterministic `BTreeMap` member lookup and pre-dispatch [`crate::acceptance::accept_kem_forms`] validation into the selected [`crate::port::IKemPort`] member, preserving single-use move recovery on every refusal (`CD-08`, `CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CD-08, CR-08, BRANCH-CALL-STAGE-OR-GRANT-SCOPE-REFUSAL, BRANCH-CALL-DISPATCH-SETUP
/// // Contract: call_kem refuses CD-08 holder-assisted Grant under IdentityScope::Entitlement before invoking the member while returning SingleUseCredentialProduct unconsumed by move, and dispatches accepted calls to the wired IKemPort member.
/// // Arrange: wire Bb1Bn254Arkworks in KemCallDeps, build an Entitlement-scoped Grant Reissue payload carrying a SingleUseCredentialProduct, and build an Asset-scoped Setup payload.
/// // Act: invoke call_kem on the Entitlement Grant Reissue payload, recover the SingleUseCredentialProduct from KemError, and invoke call_kem on the Asset Setup payload.
/// // Assert: Entitlement Grant resolves to ValueRefusal ReceiptFormRefusal { expected_slot: None } returning the credential intact, and Asset Setup resolves to Ok(KemPortOutput::Setup).
/// use std::collections::BTreeMap;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use kem_port::call::{
///     KemCallDeps, KemCallParams, KemCallPayload, KemInvocationEnvelope, KemPortMember, call_kem,
/// };
/// use kem_port::declaration::{KemIdentifier, KemOperation, KemStagePlanParams};
/// use kem_port::error::{KemDisposition, KemError, KemRefusalDetail};
/// use kem_port::port::{
///     IKemPort, KemDecapsulateCallFuture, KemDecapsulateParams, KemDecapsulatePayload,
///     KemEncapsulateCallFuture, KemEncapsulateParams, KemEncapsulatePayload,
///     KemEntitlementIdentityBinding, KemIdentityBinding, KemIssueCallFuture, KemIssueParams,
///     KemIssuePayload, KemPortInput, KemPortOutput, KemReissueCallFuture, KemReissueInput,
///     KemReissueParams, KemReissuePayload, KemSetupCallFuture, KemSetupInput, KemSetupOutput,
///     KemSetupParams, KemSetupPayload, KemSetupSeedSource,
/// };
/// use protocol_products::credential_forms::{
///     BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, BonehBoyenBn254CredentialMaterialView,
///     BonehBoyenBn254ParameterSetMaterialView, BonehBoyenIssuanceSecretMaterialView,
///     CredentialProductFormDescriptor, CredentialView, IdentityScope,
///     IssuanceSecretFormDescriptor, IssuanceSecretProduct,
///     IssuanceSecretProductConstructorParams, IssuanceSecretView, PAIRING_SCALAR_BYTES,
///     ParameterSetFormDescriptor, ParameterSetProduct, ParameterSetProductConstructorParams,
///     ParameterSetView, SingleUseCredentialProduct, SingleUseCredentialProductConstructorParams,
/// };
/// use protocol_products::delivery_statements::DeliveryPurpose;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, EVM_UINT256_ENTITLEMENT_ID_BYTES,
///     EntitlementId, EntitlementIdConstructorParams, EntitlementIdFormDescriptor,
///     EntitlementIdView, EvmUint256EntitlementView, ParameterSetDigest,
///     ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
///     ParameterSetDigestView,
/// };
///
/// struct Bn254StubMember {
///     parameter_set: ParameterSetProduct,
///     digest: ParameterSetDigest,
/// }
///
/// impl IKemPort for Bn254StubMember {
///     fn setup<'a>(&'a self, _p: KemSetupParams, _pl: KemSetupPayload) -> KemSetupCallFuture<'a> {
///         let alpha = SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::IssuanceSecret {
///                 declared_byte_length: PAIRING_SCALAR_BYTES,
///             },
///             secret_bytes: vec![0x6C_u8; PAIRING_SCALAR_BYTES],
///         })
///         .expect("32-byte alpha");
///         let issuance_secret = IssuanceSecretProduct::try_new(
///             IssuanceSecretProductConstructorParams {
///                 form_descriptor: IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
///                 view: IssuanceSecretView::BonehBoyenBn254Asset(
///                     BonehBoyenIssuanceSecretMaterialView {
///                         parameter_set_digest: self.digest.clone(),
///                         master_scalar_alpha: alpha,
///                     },
///                 ),
///             },
///         )
///         .expect("valid issuance secret");
///         Box::pin(std::future::ready(Ok(KemSetupOutput {
///             parameter_set: self.parameter_set.clone(),
///             issuance_secret,
///             parameter_set_digest: self.digest.clone(),
///         })))
///     }
///     fn issue<'a>(&'a self, _p: KemIssueParams, _pl: KemIssuePayload) -> KemIssueCallFuture<'a> {
///         Box::pin(std::future::ready(Err(KemError::from_receipt_form_refusal(
///             KemOperation::Issue,
///             None,
///             None,
///         ))))
///     }
///     fn reissue<'a>(&'a self, _p: KemReissueParams, _pl: KemReissuePayload) -> KemReissueCallFuture<'a> {
///         Box::pin(std::future::ready(Err(KemError::from_receipt_form_refusal(
///             KemOperation::Reissue,
///             None,
///             None,
///         ))))
///     }
///     fn encapsulate<'a>(&'a self, _p: KemEncapsulateParams, _pl: KemEncapsulatePayload) -> KemEncapsulateCallFuture<'a> {
///         Box::pin(std::future::ready(Err(KemError::from_receipt_form_refusal(
///             KemOperation::Encapsulate,
///             None,
///             None,
///         ))))
///     }
///     fn decapsulate<'a>(&'a self, _p: KemDecapsulateParams, _pl: KemDecapsulatePayload) -> KemDecapsulateCallFuture<'a> {
///         Box::pin(std::future::ready(Err(KemError::from_receipt_form_refusal(
///             KemOperation::Decapsulate,
///             None,
///             None,
///         ))))
///     }
/// }
///
/// // Arrange
/// let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let asset_ps = ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
///     form_descriptor: ParameterSetFormDescriptor::BonehBoyenBn254Asset,
///     view: ParameterSetView::BonehBoyenBn254Asset(BonehBoyenBn254ParameterSetMaterialView {
///         parameter_set_digest: digest.clone(),
///         g1: [0x71_u8; BN254_EIP196_G1_BYTES],
///         u0: [0x72_u8; BN254_EIP196_G1_BYTES],
///         u1: [0x73_u8; BN254_EIP196_G1_BYTES],
///         g2: [0x84_u8; BN254_EIP197_G2_BYTES],
///         hpub: [0x85_u8; BN254_EIP197_G2_BYTES],
///     }),
/// })?;
/// let ent_ps = ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
///     form_descriptor: ParameterSetFormDescriptor::BonehBoyenBn254Entitlement,
///     view: ParameterSetView::BonehBoyenBn254Entitlement(BonehBoyenBn254ParameterSetMaterialView {
///         parameter_set_digest: digest.clone(),
///         g1: [0x71_u8; BN254_EIP196_G1_BYTES],
///         u0: [0x72_u8; BN254_EIP196_G1_BYTES],
///         u1: [0x73_u8; BN254_EIP196_G1_BYTES],
///         g2: [0x84_u8; BN254_EIP197_G2_BYTES],
///         hpub: [0x85_u8; BN254_EIP197_G2_BYTES],
///     }),
/// })?;
/// let source_credential = SingleUseCredentialProduct::try_new(
///     SingleUseCredentialProductConstructorParams {
///         form_descriptor: CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
///         view: CredentialView::BonehBoyenBn254Entitlement(
///             BonehBoyenBn254CredentialMaterialView {
///                 parameter_set_digest: digest.clone(),
///                 point_a_g1: SecretWrapper::try_new(SecretWrapperConstructorParams {
///                     form_descriptor: SecretFormDescriptor::DecryptedCredential {
///                         declared_byte_length: BN254_EIP196_G1_BYTES,
///                     },
///                     secret_bytes: vec![0x71_u8; BN254_EIP196_G1_BYTES],
///                 })?,
///                 point_b_g2: SecretWrapper::try_new(SecretWrapperConstructorParams {
///                     form_descriptor: SecretFormDescriptor::DecryptedCredential {
///                         declared_byte_length: BN254_EIP197_G2_BYTES,
///                     },
///                     secret_bytes: vec![0x84_u8; BN254_EIP197_G2_BYTES],
///                 })?,
///             },
///         ),
///     },
/// )?;
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let entitlement_id = EntitlementId::try_new(EntitlementIdConstructorParams {
///     form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
///     view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
///         bytes: [0x22_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
///     }),
/// })?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let member: KemPortMember = Arc::new(Bn254StubMember { parameter_set: asset_ps, digest });
/// let deps = KemCallDeps {
///     members: BTreeMap::from([(KemIdentifier::Bb1Bn254Arkworks, member)]),
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut refused_future = call_kem(
///     &deps,
///     KemCallParams {
///         identifier: KemIdentifier::Bb1Bn254Arkworks,
///         plan_params: KemStagePlanParams {
///             operation: KemOperation::Reissue,
///             identity_scope: IdentityScope::Entitlement,
///             delivery_purpose: Some(DeliveryPurpose::Grant),
///         },
///     },
///     KemCallPayload {
///         idempotency_key,
///         envelope: KemInvocationEnvelope::Fresh(KemPortInput::Reissue(KemReissueInput {
///             parameter_set: ent_ps,
///             source_credential,
///             identity_binding: KemIdentityBinding::EntitlementToken(
///                 KemEntitlementIdentityBinding {
///                     deployment_id,
///                     entitlement_id,
///                 },
///             ),
///         })),
///     },
/// );
/// let Poll::Ready(Err(refusal)) = refused_future.as_mut().poll(&mut cx) else {
///     return Err("entitlement grant must resolve to Ready(Err)".into());
/// };
/// let refusal_disp = refusal.disposition();
/// let refusal_detail = refusal.refusal_detail().cloned();
/// let recovered = refusal
///     .into_unconsumed_single_use()
///     .ok_or("single-use credential must be recovered")?
///     .try_into_credential()
///     .map_err(|_| "expected SingleUseCredentialProduct")?;
/// let mut setup_future = call_kem(
///     &deps,
///     KemCallParams {
///         identifier: KemIdentifier::Bb1Bn254Arkworks,
///         plan_params: KemStagePlanParams {
///             operation: KemOperation::Setup,
///             identity_scope: IdentityScope::Asset,
///             delivery_purpose: None,
///         },
///     },
///     KemCallPayload {
///         idempotency_key,
///         envelope: KemInvocationEnvelope::Fresh(KemPortInput::Setup(KemSetupInput {
///             seed_source: KemSetupSeedSource::FreshEntropy,
///         })),
///     },
/// );
/// let Poll::Ready(Ok(KemPortOutput::Setup(setup_out))) = setup_future.as_mut().poll(&mut cx) else {
///     return Err("asset setup must resolve to Ready(Ok(Setup))".into());
/// };
///
/// // Assert
/// assert_eq!(refusal_disp, KemDisposition::ValueRefusal);
/// assert_eq!(
///     refusal_detail,
///     Some(KemRefusalDetail::ReceiptFormRefusal {
///         operation: KemOperation::Reissue,
///         expected_slot: None,
///     })
/// );
/// assert_eq!(
///     recovered.form_descriptor(),
///     CredentialProductFormDescriptor::BonehBoyenBn254Entitlement
/// );
/// assert_eq!(
///     setup_out.parameter_set.form_descriptor(),
///     ParameterSetFormDescriptor::BonehBoyenBn254Asset
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_kem<'a>(
    deps: &'a KemCallDeps,
    params: KemCallParams,
    payload: KemCallPayload,
) -> KemPortCallFuture<'a> {
    let telemetry_ctx = KemCallTelemetryContext::from_call(&params, &payload);
    let span = telemetry_ctx.build_span();
    let selected_member = deps.members.get(&params.identifier);

    Box::pin(
        async move {
            let timer = TelemetryTimer::start();
            let outcome = execute_call_kem_inner(selected_member, params, payload).await;
            telemetry_ctx.emit_outcome_event(timer.elapsed_micros(), &outcome);
            outcome
        }
        .instrument(span),
    )
}
