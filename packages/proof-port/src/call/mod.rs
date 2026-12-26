//! Single delivery-proof family call entrypoint and `test-support` producer and consumer contract test runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], and [`protocol_products::compatibility_suite`].
//!
//! This entry family-port folder sits at the top of `proof-port` above [`crate::declaration`], [`crate::error`], [`crate::port`], and [`crate::acceptance`], with zero concrete, vendor, or algebraic-capability dependencies and zero direct process-boundary coupling.
//! It owns the sole `proof-port` family call entrypoint `call_delivery_proof`, dispatching constructed `IDeliveryProofPort` members keyed by `DeliveryProofIdentifier` (`lnp22_ve_cat5`, `lnp22_ve_cat3`, `dual_lnp22_schnorr_bls12_381`, `schnorr_bls12_381_arkworks`, `schnorr_bls12_381_halo2curves`, `schnorr_bn254_arkworks`, `schnorr_bn254_halo2curves`) so callers never hold or invoke a concrete directly.
//! Before invoking a member port, `call_delivery_proof` enforces member-selection registration, envelope-operation alignment, and pre-dispatch cross-slot form acceptance via `accept_delivery_proof_forms` (returning unconsumed move-only `ReissueWitnessProduct` and `WrapCoinsProduct` inputs intact inside `DeliveryProofError` on every pre-effect refusal).
//! After member completion, `call_delivery_proof` verifies emitted output forms, `SingleUseCommitMode::OutputEmission` commit receipts, chained-transfer author-secret usage, and verified settlement bindings fail-closed.
//! Behind `#[cfg(any(test, feature = "test-support"))]`, it owns owned-object builders, a concrete-free `DeliveryProofReferencePort` implementing `IDeliveryProofPort` without adding mock variants to `DeliveryProofIdentifier`, multi-sample seeded `proptest` valid and shrinking malformed call-case generators, persisted regression replay, and reusable four-slot `run_delivery_proof_producer_contract` and `run_delivery_proof_consumer_contract` runners executed in-package and by every downstream `concrete-proof-*` package.
//!
//! Requirements:
//! - `CD-01@v3`
//! - `CD-02@v3`
//! - `CR-09@v3`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero concrete, vendor, or algebraic-capability types):
//! - Registered member entry, ordered member registry, family-call dependencies, parameters, payload, direct return/future aliases, and sole family-call entrypoint in `interface.rs`:
//!   - `DeliveryProofRegisteredMember` (`!Clone`, `!Copy`, `Send + Sync + 'static`, omitting `Default` in production, `{ pub declaration: DeliveryProofMemberDeclaration, pub port: DeliveryProofPortBox }` over `DeliveryProofMemberDeclaration` from [`crate::declaration`] and `DeliveryProofPortBox` from [`crate::port`]):
//!     - Rationale: pairs each constructed `Box<dyn IDeliveryProofPort>` handle with its own `DeliveryProofMemberDeclaration` so pre-dispatch acceptance checks the registered member's actual declaration (supporting real-member declaration variation tests) rather than synthesizing a declaration independently, and implements secret-free `std::fmt::Debug` formatting `declaration` alongside `"<dyn IDeliveryProofPort>"` so `IDeliveryProofPort` stays free of a `Debug` supertrait bound.
//!   - `DeliveryProofMemberRegistry` (`BTreeMap<DeliveryProofIdentifier, DeliveryProofRegisteredMember>` over `DeliveryProofIdentifier` from [`crate::declaration`]) and `DeliveryProofCallDeps` (`!Clone`, `!Copy`, `Send + Sync + 'static`, omitting `Default` in production, `{ pub members: DeliveryProofMemberRegistry }`), implementing secret-free `std::fmt::Debug` iterating `BTreeMap` entries in canonical ascending `DeliveryProofIdentifier` order.
//!   - `DeliveryProofCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub identifier: DeliveryProofIdentifier, pub plan_params: DeliveryProofStagePlanParams }` over `DeliveryProofIdentifier` and `DeliveryProofStagePlanParams` from [`crate::declaration`]), exposing `const fn error_context(self) -> DeliveryProofErrorContext` populating all four optional fields of `DeliveryProofErrorContext` from [`crate::error`].
//!   - `DeliveryProofCallPayload` (`!Clone`, `!Copy`, `Send + Sync + 'static`, omitting `Default` in production, `{ pub context: DeliveryProofExecutionContext, pub envelope: DeliveryProofInvocationEnvelope }` over `DeliveryProofExecutionContext` and `DeliveryProofInvocationEnvelope` from [`crate::port`]):
//!     - Binds `StageIdempotencyKey` and optional secret-safe `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`] inside `context` alongside `ProveMint`, `ProveTransfer`, or `Verify` slot inputs inside `envelope` (carrying `ParameterSetProduct` and move-only `ReissueWitnessProduct` from [`protocol_products::credential_forms`], `DeliveryStatementProduct` and `DeliveryProofProduct` from [`protocol_products::delivery_statements`], move-only `WrapCoinsProduct` and optional `EnvelopeSecretKeyProduct` from [`protocol_products::envelope_and_pop_forms`], `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`], and `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`]).
//!     - Exposes `const fn operation_kind(&self) -> DeliveryProofOperationKind`, `input_form_set(&self) -> DeliveryProofInputFormSet`, non-consuming `unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors`, consuming `into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs` over [`crate::error`], form-descriptor-only `std::fmt::Debug` and `std::fmt::Display` safe for workspace instrumentation, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`.
//!   - Direct family-call return, heap-allocated sendable future, and function-pointer aliases (with zero per-function `<Fn>SuccessReturn` or `<Fn>ErrorReturn` wrapper around `DeliveryProofOperationOutput` from [`crate::port`] or `DeliveryProofError` from [`crate::error`]):
//!     - `DeliveryProofCallReturn` (`Result<DeliveryProofOperationOutput, DeliveryProofError>`).
//!     - `DeliveryProofCallFuture<'a>` (`Pin<Box<dyn Future<Output = DeliveryProofCallReturn> + Send + 'a>>`).
//!     - `DeliveryProofCallFn` (`for<'a> fn(&'a DeliveryProofCallDeps, DeliveryProofCallParams, DeliveryProofCallPayload) -> DeliveryProofCallFuture<'a>`).
//!   - Primary family-call function `call_delivery_proof<'a>(deps: &'a DeliveryProofCallDeps, params: DeliveryProofCallParams, payload: DeliveryProofCallPayload) -> DeliveryProofCallFuture<'a>`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders and standalone function mock:
//!     - `DeliveryProofRegisteredMemberOverrides` (`{ pub declaration: Option<DeliveryProofMemberDeclaration> }`) and `build_delivery_proof_registered_member(port: DeliveryProofPortBox, overrides: DeliveryProofRegisteredMemberOverrides) -> DeliveryProofRegisteredMember` (taking handed `port` ahead of `overrides`).
//!     - `DeliveryProofCallDepsOverrides` (`{ pub members: Option<DeliveryProofMemberRegistry> }`) and `build_delivery_proof_call_deps(overrides: DeliveryProofCallDepsOverrides) -> DeliveryProofCallDeps` (defaulting `members` across all seven `DeliveryProofIdentifier::ALL` variants wired to canonical `DeliveryProofReferencePort` instances).
//!     - `DeliveryProofCallParamsOverrides`, `build_delivery_proof_call_params`, `DeliveryProofCallPayloadOverrides`, and `build_delivery_proof_call_payload`.
//!     - Grouped call-case record `DeliveryProofCallCase` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `{ pub params: DeliveryProofCallParams, pub payload: DeliveryProofCallPayload }`, form-descriptor-only `Debug` and `Display`, `PartialEq`, `Eq`) with `DeliveryProofCallCaseOverrides`, `build_delivery_proof_call_case`, and standalone function mock `mock_call_delivery_proof`.
//!   - Concrete-free in-memory reference port double `DeliveryProofReferencePort` implementing `IDeliveryProofPort` (adding zero mock variants to `DeliveryProofIdentifier`):
//!     - Closed fault-injection mode `DeliveryProofReferenceFaultMode` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL: [Self; 5]`, `const fn name(self) -> &'static str`): `Canonical` (`"canonical"`), `PreEffectMemberFailure` (`"pre_effect_member_failure"`), `ValueRefusalMemberFailure` (`"value_refusal_member_failure"`), `MismatchedEmittedProofForm` (`"mismatched_emitted_proof_form"`), and `MismatchedAuthorSecretUsage` (`"mismatched_author_secret_usage"`).
//!     - `DeliveryProofReferencePortConstructorParams` (`{ pub declaration: DeliveryProofMemberDeclaration, pub fault_mode: DeliveryProofReferenceFaultMode }`), `DeliveryProofReferencePort::new`, `DeliveryProofReferencePortConstructorParamsOverrides`, `build_delivery_proof_reference_port_constructor_params`, and `build_delivery_proof_reference_port`.
//!   - Pluggable valid-sample source and multi-sample seeded `proptest` valid and shrinking malformed call-case generators:
//!     - Fixed three-arity `BuildValidEnvelopeParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub identifier: DeliveryProofIdentifier, pub plan_params: DeliveryProofStagePlanParams }`, with `BuildValidEnvelopeParamsOverrides` and `build_build_valid_envelope_params`) and `BuildValidEnvelopePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub sample_seed: u64 }`, with `BuildValidEnvelopePayloadOverrides` and `build_build_valid_envelope_payload`).
//!     - `IDeliveryProofValidSampleSource: Send + Sync` (`fn build_valid_envelope(&self, params: BuildValidEnvelopeParams, payload: BuildValidEnvelopePayload) -> DeliveryProofInvocationEnvelope`), `DeliveryProofValidSampleSourceBox` (`Box<dyn IDeliveryProofValidSampleSource>`), and concrete-free default `ProtocolProductsValidSampleSource` (`ProtocolProductsValidSampleSourceOverrides`, `build_protocol_products_valid_sample_source`):
//!       Rationale: lets `proof-port` exercise every admitted stage combination over [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::delivery_statements`] with zero algebraic-capability dependency while allowing downstream `concrete-proof-*` packages to supply algebraically satisfying lattice or pairing witness, envelope, statement, and proof tuples into the shared contract runners.
//!     - Strategy alias `DeliveryProofCallCaseStrategy` (`proptest::strategy::BoxedStrategy<DeliveryProofCallCase>`), valid generators `arb_valid_delivery_proof_call_case_for_stage`, `arb_valid_delivery_proof_call_case_for_member`, and `arb_valid_delivery_proof_call_case`, and shrinking malformed/mismatch generators `arb_malformed_delivery_proof_call_case_for_member` and `arb_malformed_delivery_proof_call_case`.
//!   - Persisted regression case and closed contract-check identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - `DeliveryProofContractRegressionCase` (`{ pub identifier: DeliveryProofIdentifier, pub plan_params: DeliveryProofStagePlanParams, pub sample_seed: u64, pub corrupted_slot: Option<DeliveryProofInputSlot> }`, secret-free and `Copy`, with `DeliveryProofContractRegressionCaseOverrides` and `build_delivery_proof_contract_regression_case`).
//!     - `DeliveryProofProducerContractCheck` (`ALL: [Self; 4]`, `const fn name(self) -> &'static str`): `PersistedRegressionReplay` (`"persisted_regression_replay"`), `ProveMintEmittedFormAndReceipt` (`"prove_mint_emitted_form_and_receipt"`), `ProveTransferEmittedFormAndReceipt` (`"prove_transfer_emitted_form_and_receipt"`), and `VerifyEmittedBinding` (`"verify_emitted_binding"`).
//!     - `DeliveryProofConsumerContractCheck` (`ALL: [Self; 5]`, `const fn name(self) -> &'static str`): `PersistedRegressionReplay` (`"persisted_regression_replay"`), `AcceptedFormsSucceed` (`"accepted_forms_succeed"`), `UnacceptedDescriptorVariantsRefused` (`"unaccepted_descriptor_variants_refused"`), `WrapperBoundsEnforced` (`"wrapper_bounds_enforced"`), and `MalformedEncodingAndCrossSlotValueRefusal` (`"malformed_encoding_and_cross_slot_value_refusal"`).
//!   - Reusable four-slot producer contract runner `run_delivery_proof_producer_contract(deps: &DeliveryProofProducerContractDeps, params: DeliveryProofProducerContractParams, payload: DeliveryProofProducerContractPayload) -> DeliveryProofProducerContractReturn` (`DeliveryProofProducerContractFn`, `mock_run_delivery_proof_producer_contract`) with `Overrides` and `build_*` builders:
//!     - `DeliveryProofProducerContractDeps` (`{ pub call_deps: DeliveryProofCallDeps, pub sample_source: DeliveryProofValidSampleSourceBox }`, secret-free `Debug`), `DeliveryProofProducerContractParams` (`Copy`, `{ pub identifier: DeliveryProofIdentifier, pub cases_per_admitted_stage: u32, pub deterministic_seed: u64 }`), `DeliveryProofProducerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `{ pub persisted_regressions: Vec<DeliveryProofContractRegressionCase> }` — held as `Vec` because persisted fixtures replay in chronological sequence ahead of new seeded cases and duplicate entries may repeat), and `DeliveryProofProducerContractSuccessReturn` (`Copy`, `{ pub identifier: DeliveryProofIdentifier, pub replayed_regressions: usize, pub verified_stages: usize, pub verified_outputs: usize }`).
//!     - Uniquely owned thread-safe `DeliveryProofProducerContractError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, delegating `std::error::Error::source` to `Some(source)` on `DeliveryStatements` and `None` otherwise) and `DeliveryProofProducerContractReturn` (`Result<DeliveryProofProducerContractSuccessReturn, DeliveryProofProducerContractError>`):
//!       `UnregisteredTargetMember { identifier: DeliveryProofIdentifier }`, `ZeroCasesPerAdmittedStage`, `ProducerCallRefused { check: DeliveryProofProducerContractCheck, minimized_regression: Box<DeliveryProofContractRegressionCase>, disposition: DeliveryProofDisposition }`, `EmittedOutputFormViolation { check: DeliveryProofProducerContractCheck, minimized_regression: Box<DeliveryProofContractRegressionCase> }`, `DeliveryStatements { check: DeliveryProofProducerContractCheck, minimized_regression: Box<DeliveryProofContractRegressionCase>, source: DeliveryStatementsError }`, and `VerifiedBindingMismatch { check: DeliveryProofProducerContractCheck, minimized_regression: Box<DeliveryProofContractRegressionCase> }`.
//!   - Reusable four-slot consumer contract runner `run_delivery_proof_consumer_contract(deps: &DeliveryProofConsumerContractDeps, params: DeliveryProofConsumerContractParams, payload: DeliveryProofConsumerContractPayload) -> DeliveryProofConsumerContractReturn` (`DeliveryProofConsumerContractFn`, `mock_run_delivery_proof_consumer_contract`) with `Overrides` and `build_*` builders:
//!     - `DeliveryProofConsumerContractDeps` (`{ pub call_deps: DeliveryProofCallDeps, pub sample_source: DeliveryProofValidSampleSourceBox }`, secret-free `Debug`), `DeliveryProofConsumerContractParams` (`Copy`, `{ pub identifier: DeliveryProofIdentifier, pub cases_per_check: u32, pub deterministic_seed: u64 }`), `DeliveryProofConsumerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `{ pub persisted_regressions: Vec<DeliveryProofContractRegressionCase> }` — held as `Vec` for chronological regression replay sequence ahead of new seeded cases where duplicate entries may repeat), and `DeliveryProofConsumerContractSuccessReturn` (`Copy`, `{ pub identifier: DeliveryProofIdentifier, pub replayed_regressions: usize, pub accepted_cases_verified: usize, pub unaccepted_variants_refused: usize, pub boundary_cases_verified: usize, pub malformed_cases_refused: usize }`).
//!     - Uniquely owned thread-safe `DeliveryProofConsumerContractError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes) and `DeliveryProofConsumerContractReturn` (`Result<DeliveryProofConsumerContractSuccessReturn, DeliveryProofConsumerContractError>`):
//!       - Target, count, and accepted-input variants: `UnregisteredTargetMember { identifier: DeliveryProofIdentifier }`, `ZeroCasesPerCheck`, and `AcceptedInputRefused { check: DeliveryProofConsumerContractCheck, minimized_regression: Box<DeliveryProofContractRegressionCase>, disposition: DeliveryProofDisposition }`.
//!       - Refusal, disposition, and single-use recovery variants: `UnacceptedDescriptorAccepted { check: DeliveryProofConsumerContractCheck, minimized_regression: Box<DeliveryProofContractRegressionCase>, slot: DeliveryProofInputSlot }`, `OutOfBoundsWrapperAccepted { check: DeliveryProofConsumerContractCheck, minimized_regression: Box<DeliveryProofContractRegressionCase>, slot: DeliveryProofInputSlot }`,
//!         `MalformedOrMismatchedInputAccepted { check: DeliveryProofConsumerContractCheck, minimized_regression: Box<DeliveryProofContractRegressionCase>, slot: DeliveryProofInputSlot }`, `UnexpectedRefusalDisposition { check: DeliveryProofConsumerContractCheck, minimized_regression: Box<DeliveryProofContractRegressionCase>, actual_disposition: DeliveryProofDisposition }`, and `MissingSingleUseInputRecovery { check: DeliveryProofConsumerContractCheck, minimized_regression: Box<DeliveryProofContractRegressionCase> }`.
//!
//! Branches (`DeliveryProofCallParams` and `#[cfg(any(test, feature = "test-support"))]` closed-set and contract-parameter `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `DeliveryProofCallParams` instances and, under `#[cfg(any(test, feature = "test-support"))]`, `DeliveryProofReferenceFaultMode::ALL`, `DeliveryProofProducerContractCheck::ALL`, `DeliveryProofConsumerContractCheck::ALL`, `BuildValidEnvelopeParams`, `BuildValidEnvelopePayload`, `DeliveryProofContractRegressionCase`, `DeliveryProofProducerContractParams`, `DeliveryProofProducerContractSuccessReturn`, `DeliveryProofConsumerContractParams`, and `DeliveryProofConsumerContractSuccessReturn` values are compared via `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` declaration order and orders structured parameter and regression records deterministically by declared field order without hand-written `Ord` implementations. Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending total order.
//!
//! Branches (`DeliveryProofCallParams::error_context`):
//! - `BRANCH-CALL-PARAMS-ERROR-CONTEXT`: Condition: `DeliveryProofCallParams::error_context(self)` is evaluated for any `(identifier, plan_params)` pair.
//!   Decision: projects `Some(self.identifier)`, `Some(self.plan_params.operation)`, `Some(self.plan_params.purpose)`, and `Some(self.plan_params.verifier_form)` directly into `DeliveryProofErrorContext` without heap allocation or text formatting (`CR-09`). Dependency: none.
//!   Outcome: returns `DeliveryProofErrorContext` carrying all four closed-identifier stage context fields populated.
//!
//! Branches (`std::fmt::Debug` on `DeliveryProofRegisteredMember`, `DeliveryProofCallDeps`, and `#[cfg(any(test, feature = "test-support"))]` `DeliveryProofProducerContractDeps` and `DeliveryProofConsumerContractDeps`):
//! - `BRANCH-CALL-DEPS-SECRET-FREE-DEBUG`: Condition: `DeliveryProofRegisteredMember`, `DeliveryProofCallDeps`, or under `#[cfg(any(test, feature = "test-support"))]` `DeliveryProofProducerContractDeps` or `DeliveryProofConsumerContractDeps` is formatted via `std::fmt::Debug`.
//!   Decision: formats `DeliveryProofMemberDeclaration` and `BTreeMap` member keys in deterministic ascending `DeliveryProofIdentifier` order alongside static opaque port-handle placeholders (`"<dyn IDeliveryProofPort>"` and `"<dyn IDeliveryProofValidSampleSource>"`) without requiring `Debug` on trait objects or exposing secret state.
//!   Dependency: `DeliveryProofMemberDeclaration::fmt` from [`crate::declaration`] and `std::fmt::Formatter`.
//!   Outcome: writes deterministic secret-free diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`DeliveryProofCallPayload::operation_kind`, `DeliveryProofCallPayload::input_form_set`, `DeliveryProofCallPayload::unconsumed_input_descriptors`, `DeliveryProofCallPayload::into_unconsumed_inputs`, `std::fmt::Debug` / `std::fmt::Display`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq::eq` across `DeliveryProofCallPayload` and `DeliveryProofCallCase`):
//! - `BRANCH-CALL-PAYLOAD-PROJECTIONS`: Condition: `operation_kind(&self)`, `input_form_set(&self)`, or `unconsumed_input_descriptors(&self)` is invoked on `DeliveryProofCallPayload` wrapping `ProveMint`, `ProveTransfer` (with or without `author_envelope_secret_key`), or `Verify`.
//!   Decision: borrows `self.envelope` in place and delegates descriptor projection to `DeliveryProofInvocationEnvelope` without decoding product encodings, copying secret bytes, or consuming move-only single-use wrappers (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `DeliveryProofInvocationEnvelope::operation_kind`, `DeliveryProofInvocationEnvelope::input_form_set`, and `DeliveryProofInvocationEnvelope::unconsumed_input_descriptors` from [`crate::port`].
//!   Outcome: returns the exact `DeliveryProofOperationKind`, `DeliveryProofInputFormSet`, or `DeliveryProofUnconsumedInputDescriptors` matching `self.envelope`.
//! - `BRANCH-CALL-PAYLOAD-INTO-UNCONSUMED-INPUTS`: Condition: `into_unconsumed_inputs(self)` consumes `DeliveryProofCallPayload` on a pre-effect `ValueRefusal` or `PreEffectFailure` across `ProveMint`, `ProveTransfer`, or `Verify`.
//!   Decision: drops `self.context` and delegates `self.envelope.into_unconsumed_inputs()`, moving unconsumed `ReissueWitnessProduct` and `WrapCoinsProduct` wrappers intact on `ProveMint` and `ProveTransfer` (while dropping and zeroize-scrubbing any optional `EnvelopeSecretKeyProduct`) and returning `DeliveryProofUnconsumedInputs::none()` on `Verify` (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `DeliveryProofInvocationEnvelope::into_unconsumed_inputs` from [`crate::port`].
//!   Outcome: returns `DeliveryProofUnconsumedInputs` by move preserving all single-use inputs on prove stages and all-`None` slots on `Verify`.
//! - `BRANCH-CALL-PAYLOAD-DIAGNOSTIC-RENDERING`: Condition: `DeliveryProofCallPayload` (or `#[cfg(any(test, feature = "test-support"))]` `DeliveryProofCallCase`) is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: renders `DeliveryProofExecutionContext` (and `DeliveryProofCallParams` on `DeliveryProofCallCase`) alongside `DeliveryProofInvocationEnvelope` closed form-descriptor summaries without reading, copying, or emitting wrapped secret bytes or variable-length canonical product encodings (`CR-09`).
//!   Dependency: `DeliveryProofInvocationEnvelope::fmt` from [`crate::port`] and `std::fmt::Formatter`.
//!   Outcome: writes secret-free form-descriptor diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-CALL-PAYLOAD-TEST-EQUALITY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `DeliveryProofCallPayload` or `DeliveryProofCallCase` instances are compared via `PartialEq::eq`.
//!   Decision: compares `DeliveryProofCallParams`, `DeliveryProofExecutionContext`, and `DeliveryProofInvocationEnvelope` using test-configuration constant-time equality across secret and single-use products.
//!   Dependency: `DeliveryProofInvocationEnvelope::eq` from [`crate::port`].
//!   Outcome: returns `true` when all parameters, execution context fields, descriptors, public products, and secret/single-use wrappers match in form and content, and `false` otherwise.
//!
//! Branches (`call_delivery_proof`):
//! - `BRANCH-CALL-UNSELECTED-MEMBER@v3`:
//!   Condition: `deps.members.get(&params.identifier)` returns `None`, or returns `Some(registered)` with `registered.declaration.identifier() != params.identifier`.
//!   Decision: refuses dispatch to an unregistered or mismatched-declaration member before running acceptance or invoking any port handle, and moves unconsumed single-use `ReissueWitnessProduct` and `WrapCoinsProduct` wrappers intact into the error (`CD-01@v3`, `CD-02@v3`, `CR-09@v3`).
//!   Dependency: `BTreeMap::get`, `DeliveryProofMemberDeclaration::identifier` from [`crate::declaration`], `DeliveryProofCallParams::error_context`, `DeliveryProofCallPayload::into_unconsumed_inputs`, and `DeliveryProofError::new` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` with `DeliveryProofDisposition::ValueRefusal`, `params.error_context()`, `DeliveryProofRefusalDetail::UnselectedIdentifier { identifier: params.identifier }` (via `DeliveryProofFailureEnvelope::UnselectedMember` with `DeliveryProofPreEffectDisposition::ValueRefusal`), and unconsumed single-use inputs recovered by move.
//! - `BRANCH-CALL-ENVELOPE-OPERATION-MISMATCH@v3`:
//!   Condition: `deps.members.get(&params.identifier)` yields `Some(registered)` with `registered.declaration.identifier() == params.identifier`, and `payload.operation_kind() != params.plan_params.operation`.
//!   Decision: refuses invocation envelopes whose `DeliveryProofInvocationEnvelope` arm (`ProveMint`, `ProveTransfer`, or `Verify`) disagrees with `params.plan_params.operation` ahead of acceptance and port dispatch (reporting `DeliveryProofInputSlot::SingleUseWitness` when `params.plan_params.operation` is `ProveMint` or `ProveTransfer` and `DeliveryProofInputSlot::DeliveryProof` when `params.plan_params.operation` is `Verify`), and recovers unconsumed single-use inputs by move (`CD-01@v3`, `CD-02@v3`, `CR-09@v3`).
//!   Dependency: `DeliveryProofCallPayload::operation_kind`, `DeliveryProofCallParams::error_context`, `DeliveryProofCallPayload::into_unconsumed_inputs`, and `DeliveryProofError::new` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` with `DeliveryProofDisposition::ValueRefusal`, `params.error_context()`, `DeliveryProofRefusalDetail::ReceiptFormRefusal { expected_slot, violated_relation: None, expected_form: None, actual_form: None }`, and unconsumed single-use inputs recovered by move.
//! - `BRANCH-CALL-PRE-DISPATCH-FORM-REFUSAL@v3`:
//!   Condition: `registered` matches `params.identifier`, `payload.operation_kind() == params.plan_params.operation`, and `accept_delivery_proof_forms(&DeliveryProofAcceptanceDeps, DeliveryProofAcceptanceParams { declaration: registered.declaration.clone(), plan_params: params.plan_params }, DeliveryProofAcceptancePayload { input_forms: payload.input_form_set(), companion_forms: None })` returns `Err(composition_refusal)` (refusing unaccepted plan parameters or `Grant` under `IdentityScope::Entitlement`, missing or unexpected slots, `Q17g` pairwise envelope algebras, mismatched slot product forms, out-of-bounds wrapper byte lengths, or mismatched wrapper custody descriptors).
//!   Decision: exhaustively maps every `DeliveryProofCompositionRefusal` variant onto its `(DeliveryProofInputSlot, Option<DeliveryProofCrossSlotRelation>, Option<DeliveryProofSlotFormDescriptor>, Option<DeliveryProofSlotFormDescriptor>)` receipt-refusal projection without decoding payload bytes or invoking `registered.port`, and moves unconsumed single-use inputs intact into `DeliveryProofError` (`CD-01@v3`, `CD-02@v3`, `CR-09@v3`).
//!   Dependency: `DeliveryProofCallPayload::input_form_set`, `accept_delivery_proof_forms` from [`crate::acceptance`], `DeliveryProofCallParams::error_context`, `DeliveryProofCallPayload::into_unconsumed_inputs`, and `DeliveryProofError::new` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` with `DeliveryProofDisposition::ValueRefusal`, `params.error_context()`, `DeliveryProofRefusalDetail::ReceiptFormRefusal { expected_slot, violated_relation, expected_form, actual_form }`, and unconsumed single-use inputs recovered by move.
//! - `BRANCH-CALL-MEMBER-ERROR-PROPAGATED@v3`:
//!   Condition: pre-dispatch acceptance returns `Ok(accepted_forms)`, `registered.port` is invoked via `prove_mint`, `prove_transfer`, or `verify`, and the awaited port future resolves to `Err(member_error)`.
//!   Decision: surfaces `member_error` unchanged, preserving its concrete-independent `DeliveryProofDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`), uniquely owned opaque member error source (`Box<dyn std::error::Error + Send + Sync + 'static>`) or `DeliveryProofRefusalDetail`, `DeliveryProofErrorContext`, and any unconsumed move-only single-use inputs (`CD-01@v3`, `CD-02@v3`, `CR-09@v3`).
//!   Dependency: `IDeliveryProofPort::prove_mint`, `IDeliveryProofPort::prove_transfer`, or `IDeliveryProofPort::verify` from [`crate::port`].
//!   Outcome: resolves to `Err(member_error)` unchanged.
//! - `BRANCH-CALL-EMITTED-OUTPUT-FORM-MISMATCH@v3`:
//!   Condition: pre-dispatch acceptance returns `Ok(accepted_forms)`, the awaited `IDeliveryProofPort` method resolves to `Ok(...)`, and the resulting `DeliveryProofOperationOutput` violates post-dispatch verification against `accepted_forms`:
//!   `!operation_output.matches_output_form(accepted_forms.output_form())`; or on `MintProof`/`TransferProof`, `witness_commit_receipt` or `wrap_coins_commit_receipt` disagrees with `SingleUseCommitMode::OutputEmission`, `slot_profile` byte-length bounds (`1..=max_encoded_bytes`), `expected_single_use_form`, or `accepted_forms` wrapper descriptors; or on `TransferProof`, `used_author_envelope_secret_key != accepted_forms.slot_profile().author_secret_key_slot.map(|slot| slot.secret_key_form)`; or on `VerifiedDelivery`, `binding` contradicts `(params.plan_params.purpose, accepted_forms.statement_version(), params.plan_params.verifier_form, params.plan_params.credential_form, accepted_forms.identity_scope(), accepted_forms.carries_shared_t3_context_digest(), accepted_forms.chains_previous_envelope())`.
//!   Decision: refuses the non-conforming member output fail-closed, projecting the violated `DeliveryProofInputSlot`, `DeliveryProofCrossSlotRelation`, and expected vs actual `DeliveryProofSlotFormDescriptor` into `DeliveryProofFailureEnvelope::ReceiptForm` with `DeliveryProofUnconsumedInputs::none()` (`CD-01@v3`, `CD-02@v3`, `CR-09@v3`).
//!   Dependency: `DeliveryProofOperationOutput::matches_output_form` from [`crate::port`], `DeliveryProofAcceptedForms::output_form` and `DeliveryProofAcceptedForms::slot_profile` from [`crate::acceptance`], `SingleUseCommitReceipt::commit_mode` and `SingleUseCommitReceipt::form_descriptor` from [`boundary_wrappers::single_use_wrapper`], and `DeliveryProofUnconsumedInputs::none` and `DeliveryProofError::new` from [`crate::error`].
//!   Outcome: resolves to `Err(DeliveryProofError)` with `DeliveryProofDisposition::ValueRefusal`, `params.error_context()`, `DeliveryProofRefusalDetail::ReceiptFormRefusal { expected_slot, violated_relation, expected_form, actual_form }`, and empty `DeliveryProofUnconsumedInputs`.
//! - `BRANCH-CALL-PROVE-MINT-SUCCESS@v3`:
//!   Condition: `registered` matches `params.identifier`, `payload.envelope` is `DeliveryProofInvocationEnvelope::ProveMint(input)` with `params.plan_params.operation == DeliveryProofOperationKind::ProveMint` (`Mint` or `Replacement`), `accept_delivery_proof_forms` returns `Ok(accepted_forms)`, `registered.port.prove_mint` resolves to `Ok(mint_output)`, and post-dispatch output-form and single-use `OutputEmission` commit-receipt verification succeeds.
//!   Decision: dispatches `ProveMintParams { plan_params: params.plan_params }` and `ProveMintPayload { context: payload.context, input }` to `registered.port.prove_mint` and verifies `DeliveryProofOperationOutput::MintProof(mint_output)` against `accepted_forms` (`CD-01@v3`, `CR-09@v3`).
//!   Dependency: `accept_delivery_proof_forms` from [`crate::acceptance`], `IDeliveryProofPort::prove_mint` and `DeliveryProofOperationOutput::matches_output_form` from [`crate::port`], and `SingleUseCommitReceipt::commit_mode` and `SingleUseCommitReceipt::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: resolves to `Ok(DeliveryProofOperationOutput::MintProof(mint_output))`.
//! - `BRANCH-CALL-PROVE-TRANSFER-SUCCESS@v3`:
//!   Condition: `registered` matches `params.identifier`, `payload.envelope` is `DeliveryProofInvocationEnvelope::ProveTransfer(input)` with `params.plan_params.operation == DeliveryProofOperationKind::ProveTransfer` (`Resale`, or `IdentityScope::Asset` holder-assisted `Grant`), `accept_delivery_proof_forms` returns `Ok(accepted_forms)`, `registered.port.prove_transfer` resolves to `Ok(transfer_output)` (with `used_author_envelope_secret_key: None` on `1`-step unchained `Lnp22VeCat5`/`Lnp22VeCat3` and `Some(secret_key_form)` on `E_o`-chained `Schnorr*` and conjunctive `Alternative D`), and post-dispatch output-form, single-use `OutputEmission` commit-receipt, and author-secret usage verification succeeds.
//!   Decision: dispatches `ProveTransferParams { plan_params: params.plan_params }` and `ProveTransferPayload { context: payload.context, input }` to `registered.port.prove_transfer` and verifies `DeliveryProofOperationOutput::TransferProof(transfer_output)` against `accepted_forms` (`CD-02@v3`, `CR-09@v3`).
//!   Dependency: `accept_delivery_proof_forms` from [`crate::acceptance`], `IDeliveryProofPort::prove_transfer` and `DeliveryProofOperationOutput::matches_output_form` from [`crate::port`], and `SingleUseCommitReceipt::commit_mode` and `SingleUseCommitReceipt::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: resolves to `Ok(DeliveryProofOperationOutput::TransferProof(transfer_output))`.
//! - `BRANCH-CALL-VERIFY-SUCCESS@v3`:
//!   Condition: `registered` matches `params.identifier`, `payload.envelope` is `DeliveryProofInvocationEnvelope::Verify(input)` with `params.plan_params.operation == DeliveryProofOperationKind::Verify`, `accept_delivery_proof_forms` returns `Ok(accepted_forms)`, `registered.port.verify` resolves to `Ok(verify_output)`, and post-dispatch output-form and `VerifiedDeliveryBinding` verification succeeds.
//!   Decision: dispatches `VerifyDeliveryParams { plan_params: params.plan_params }` and `VerifyDeliveryPayload { context: payload.context, input }` to `registered.port.verify` and verifies `DeliveryProofOperationOutput::VerifiedDelivery(verify_output)` against `accepted_forms` (`CD-01@v3`, `CD-02@v3`, `CR-09@v3`).
//!   Dependency: `accept_delivery_proof_forms` from [`crate::acceptance`], and `IDeliveryProofPort::verify` and `DeliveryProofOperationOutput::matches_output_form` from [`crate::port`].
//!   Outcome: resolves to `Ok(DeliveryProofOperationOutput::VerifiedDelivery(verify_output))`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` closed-set `name`, contract-error `Display` / `source`, `DeliveryProofReferencePort`, `arb_*` / `arb_malformed_*`, `run_delivery_proof_producer_contract`, and `run_delivery_proof_consumer_contract`):
//! - `BRANCH-CONTRACT-IDENTIFIER-SPELLING`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, any closed variant of `DeliveryProofReferenceFaultMode`, `DeliveryProofProducerContractCheck`, or `DeliveryProofConsumerContractCheck` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `DeliveryProofProducerContractError` or `DeliveryProofConsumerContractError` is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: renders secret-free diagnostic details over closed member, check, slot, disposition, and `DeliveryProofContractRegressionCase` identifiers, returning `Some(source)` from `std::error::Error::source` on `DeliveryProofProducerContractError::DeliveryStatements` and `None` on every other variant (`CR-09`).
//!   Dependency: `DeliveryProofIdentifier::name` and `DeliveryProofInputSlot::name` from [`crate::declaration`], `DeliveryProofDisposition::name` from [`crate::error`], `DeliveryStatementsError::fmt` from [`protocol_products::delivery_statements`], and `std::fmt::Formatter`.
//!   Outcome: writes the secret-free contract failure summary and returns `Some(source)` or `None`.
//! - `BRANCH-REFERENCE-PORT-EXECUTION-AND-FAULTS`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `DeliveryProofReferencePort` executes `prove_mint`, `prove_transfer`, or `verify` across `DeliveryProofReferenceFaultMode::ALL`.
//!   Decision: under `Canonical`, checks `accept_delivery_proof_forms`, decodes every slot via `ParameterSetProduct::decode_receipt`, `DeliveryStatementProduct::decode_receipt`, `ReissueWitnessProduct::decode_receipt`, `WrapCoinsProduct::decode_receipt`, optional `EnvelopeSecretKeyProduct::decode_receipt`, and relational `DeliveryProofProduct::decode_receipt` (enforcing cross-slot `parameter_set_digest` equality before committing single-use wrappers and returning `ValueRefusal` with `DeliveryProofSampleMemberError` and unconsumed `witness`/`wrap_coins` by move on any failure), commits `witness` and `wrap_coins` under `SingleUseCommitMode::OutputEmission`, and emits canonical outputs; under fault modes, injects `PreEffectFailure`, `ValueRefusal`, mismatched emitted proof forms, or mismatched `used_author_envelope_secret_key` (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `accept_delivery_proof_forms` from [`crate::acceptance`], `DeliveryProofError::new` and `build_delivery_proof_sample_member_error` from [`crate::error`], `VerifiedDeliveryBinding::from_statement_view` from [`crate::port`], `ReissueWitnessProduct::decode_receipt` and `ReissueWitnessProduct::commit` from [`protocol_products::credential_forms`], `WrapCoinsProduct::decode_receipt`, `WrapCoinsProduct::commit`, and `EnvelopeSecretKeyProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`], and `DeliveryStatementProduct::decode_receipt`, `DeliveryProofProduct::decode_receipt`, and `DeliveryProofProduct::try_new` from [`protocol_products::delivery_statements`].
//!   Outcome: resolves to the canonical `Ok` port output or the fault-mode / receipt-decode `Err(DeliveryProofError)` preserving unconsumed single-use inputs on pre-effect errors.
//! - `BRANCH-PROPTEST-VALID-CALL-CASE-GENERATORS`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, caller requests `ProtocolProductsValidSampleSource::build_valid_envelope` or a `proptest` strategy via `arb_valid_delivery_proof_call_case_for_stage`, `arb_valid_delivery_proof_call_case_for_member`, or `arb_valid_delivery_proof_call_case`.
//!   Decision: composes cross-slot-coherent, `ParameterSetDigest`-aligned boundary-extreme and seeded interior call cases across all seven `DeliveryProofIdentifier` members and every admitted `(DeliveryProofOperationKind, DeliveryPurpose, VerifierForm, CredentialForm, SuiteChainFormsIdentifier)` stage combination (`Mint`/`Resale`/`Grant`/`Replacement` interval transitions, `Evm` and `ChainPq` widths, Category 5 and Category 3 `Module-LWE` and `Regime B`/`Regime A` bounds, and optional wrapper custody descriptors) (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `arb_delivery_proof_stage_plan_params_for_member` from [`crate::declaration`], `ParameterSetProduct::try_new` and `ReissueWitnessProduct::try_new` from [`protocol_products::credential_forms`], `EnvelopeSecretKeyProduct::try_new` and `WrapCoinsProduct::try_new` from [`protocol_products::envelope_and_pop_forms`], and `DeliveryStatementProduct::try_new` and `DeliveryProofProduct::try_new` from [`protocol_products::delivery_statements`].
//!   Outcome: returns valid `DeliveryProofInvocationEnvelope` instances or `DeliveryProofCallCaseStrategy` strategies admitted by `call_delivery_proof` against `DeliveryProofReferencePort`.
//! - `BRANCH-PROPTEST-MALFORMED-CALL-CASE-GENERATORS`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, caller requests a shrinking malformed or mismatched call-case strategy via `arb_malformed_delivery_proof_call_case_for_member` or `arb_malformed_delivery_proof_call_case`.
//!   Decision: composes corrupt product encodings from `arb_malformed_parameter_set_product` and `arb_malformed_reissue_witness_product` in [`protocol_products::credential_forms`], `arb_malformed_wrap_coins_product` and `arb_malformed_envelope_secret_key_product` in [`protocol_products::envelope_and_pop_forms`], and `arb_malformed_delivery_statement_product`, `arb_malformed_delivery_proof_product`, and `arb_mismatched_delivery_statement_proof_pair` in [`protocol_products::delivery_statements`], alongside cross-slot `ParameterSetDigest` mismatches and unaccepted or out-of-bounds wrapper descriptors under valid stage plan parameters (`CR-09`).
//!   Dependency: `arb_malformed_*` and `arb_mismatched_delivery_statement_proof_pair` from [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::delivery_statements`].
//!   Outcome: returns `DeliveryProofCallCaseStrategy` emitting shrinking invalid cases refused with `DeliveryProofDisposition::ValueRefusal` and full unconsumed single-use input recovery.
//! - `BRANCH-PRODUCER-CONTRACT-RUNNER-VIOLATION`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `run_delivery_proof_producer_contract` receives an unregistered `params.identifier`, `params.cases_per_admitted_stage == 0`, or encounters a member via `call_delivery_proof` that refuses a valid sample, emits a non-matching `DeliveryProofOutputForm`, emits a `DeliveryProofProduct` failing relational `DeliveryProofProduct::decode_receipt`, or returns a `VerifiedDeliveryBinding` contradicting the verified statement view.
//!   Decision: replays `payload.persisted_regressions` and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of new seeded cases and returns a typed `DeliveryProofProducerContractError` carrying the reduced `Box<DeliveryProofContractRegressionCase>` (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `call_delivery_proof`, `IDeliveryProofValidSampleSource::build_valid_envelope`, and `DeliveryProofProduct::decode_receipt` and `DeliveryStatementProduct::decode_receipt` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `Err(DeliveryProofProducerContractError)`.
//! - `BRANCH-PRODUCER-CONTRACT-RUNNER-SUCCESS`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `params.identifier` is registered, `params.cases_per_admitted_stage >= 1`, and every replayed regression and seeded valid sample across every admitted `ProveMint`, `ProveTransfer`, and `Verify` stage succeeds through `call_delivery_proof` with conforming output descriptors, `SingleUseCommitMode::OutputEmission` receipts, relational `DeliveryProofProduct::decode_receipt` conformance, and exact `VerifiedDeliveryBinding` projection.
//!   Decision: tallies replayed regressions, verified admitted stage combinations, and verified emitted outputs (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `call_delivery_proof`, `IDeliveryProofValidSampleSource::build_valid_envelope`, and `DeliveryProofProduct::decode_receipt` and `DeliveryStatementProduct::decode_receipt` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `Ok(DeliveryProofProducerContractSuccessReturn)`.
//! - `BRANCH-CONSUMER-CONTRACT-RUNNER-VIOLATION`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `run_delivery_proof_consumer_contract` receives an unregistered `params.identifier`, `params.cases_per_check == 0`, or encounters an accepted valid input that fails, an unaccepted closed form-descriptor variant or `0`-byte / `max_encoded_bytes + 1` out-of-bounds wrapper descriptor that succeeds, a malformed encoding or cross-slot `ParameterSetDigest` mismatch that succeeds or fails with a disposition other than `DeliveryProofDisposition::ValueRefusal`, or a `ProveMint` / `ProveTransfer` refusal that fails to return its unconsumed single-use `witness` and `wrap_coins` wrappers intact by move.
//!   Decision: replays `payload.persisted_regressions` and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of new seeded cases, shrinks any failing generated case, and returns a typed `DeliveryProofConsumerContractError` carrying `Box<DeliveryProofContractRegressionCase>` (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `call_delivery_proof`, `IDeliveryProofValidSampleSource::build_valid_envelope`, `DeliveryProofError::into_unconsumed_inputs` from [`crate::error`], and `arb_malformed_delivery_proof_call_case_for_member`.
//!   Outcome: returns `Err(DeliveryProofConsumerContractError)`.
//! - `BRANCH-CONSUMER-CONTRACT-RUNNER-SUCCESS`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `params.identifier` is registered, `params.cases_per_check >= 1`, every replayed regression and accepted-form sample (including exact declared byte-bound extremes) succeeds, and every unaccepted closed form-descriptor variant, just-out-of-bounds wrapper descriptor (`0` and `max_encoded_bytes + 1`), malformed canonical encoding, and cross-slot mismatch fails with `DeliveryProofDisposition::ValueRefusal` while returning all unconsumed single-use `witness` and `wrap_coins` inputs unchanged by move.
//!   Decision: records replayed regressions, accepted cases, unaccepted-descriptor refusals, wrapper-boundary checks, and malformed-encoding refusals (`CD-01`, `CD-02`, `CR-09`).
//!   Dependency: `call_delivery_proof`, `IDeliveryProofValidSampleSource::build_valid_envelope`, `DeliveryProofError::into_unconsumed_inputs` from [`crate::error`], and `arb_malformed_delivery_proof_call_case_for_member`.
//!   Outcome: returns `Ok(DeliveryProofConsumerContractSuccessReturn)`.

mod interface;
mod interface_payload_and_aliases;
#[cfg(any(test, feature = "test-support"))]
mod interface_test_support;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_bounds;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_contract_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_builders;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_reference_helpers;
#[cfg(any(test, feature = "test-support"))]
mod mock_reference_port;
#[cfg(any(test, feature = "test-support"))]
mod mock_sample_products;
#[cfg(any(test, feature = "test-support"))]
mod mock_sample_source;
#[cfg(any(test, feature = "test-support"))]
mod mock_sample_statements;
mod projections_and_checks;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_dispatch;
#[cfg(test)]
mod test_call_member_errors;
#[cfg(test)]
mod test_call_outcomes;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_consumer_contract_success;
#[cfg(test)]
mod test_generators_and_contracts;
#[cfg(test)]
mod test_payload_and_reference_port;
#[cfg(test)]
mod test_post_dispatch_and_faults;

#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    BuildValidEnvelopeParams, BuildValidEnvelopePayload, DeliveryProofCallCase,
    DeliveryProofCallCaseStrategy, DeliveryProofConsumerContractCheck,
    DeliveryProofConsumerContractDeps, DeliveryProofConsumerContractError,
    DeliveryProofConsumerContractFn, DeliveryProofConsumerContractParams,
    DeliveryProofConsumerContractPayload, DeliveryProofConsumerContractReturn,
    DeliveryProofConsumerContractSuccessReturn, DeliveryProofContractRegressionCase,
    DeliveryProofProducerContractCheck, DeliveryProofProducerContractDeps,
    DeliveryProofProducerContractError, DeliveryProofProducerContractFn,
    DeliveryProofProducerContractParams, DeliveryProofProducerContractPayload,
    DeliveryProofProducerContractReturn, DeliveryProofProducerContractSuccessReturn,
    DeliveryProofReferenceFaultMode, DeliveryProofReferencePort,
    DeliveryProofReferencePortConstructorParams, DeliveryProofValidSampleSourceBox,
    IDeliveryProofValidSampleSource, ProtocolProductsValidSampleSource,
};
pub use self::interface::{
    DeliveryProofCallDeps, DeliveryProofCallFn, DeliveryProofCallFuture, DeliveryProofCallParams,
    DeliveryProofCallPayload, DeliveryProofCallReturn, DeliveryProofMemberRegistry,
    DeliveryProofRegisteredMember,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BuildValidEnvelopeParamsOverrides, BuildValidEnvelopePayloadOverrides,
    DeliveryProofCallCaseOverrides, DeliveryProofCallDepsOverrides,
    DeliveryProofCallParamsOverrides, DeliveryProofCallPayloadOverrides,
    DeliveryProofContractRegressionCaseOverrides,
    DeliveryProofReferencePortConstructorParamsOverrides, DeliveryProofRegisteredMemberOverrides,
    ProtocolProductsValidSampleSourceOverrides, build_build_valid_envelope_params,
    build_build_valid_envelope_payload, build_delivery_proof_call_case,
    build_delivery_proof_call_deps, build_delivery_proof_call_params,
    build_delivery_proof_call_payload, build_delivery_proof_contract_regression_case,
    build_delivery_proof_reference_port, build_delivery_proof_reference_port_constructor_params,
    build_delivery_proof_registered_member, build_protocol_products_valid_sample_source,
    mock_call_delivery_proof,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_consumer_contract_runner::run_delivery_proof_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_contract_builders::{
    DeliveryProofConsumerContractDepsOverrides, DeliveryProofConsumerContractParamsOverrides,
    DeliveryProofConsumerContractPayloadOverrides,
    DeliveryProofConsumerContractSuccessReturnOverrides,
    DeliveryProofProducerContractDepsOverrides, DeliveryProofProducerContractParamsOverrides,
    DeliveryProofProducerContractPayloadOverrides,
    DeliveryProofProducerContractSuccessReturnOverrides,
    build_delivery_proof_consumer_contract_deps, build_delivery_proof_consumer_contract_params,
    build_delivery_proof_consumer_contract_payload,
    build_delivery_proof_consumer_contract_success_return,
    build_delivery_proof_producer_contract_deps, build_delivery_proof_producer_contract_params,
    build_delivery_proof_producer_contract_payload,
    build_delivery_proof_producer_contract_success_return,
    mock_run_delivery_proof_consumer_contract, mock_run_delivery_proof_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_producer_contract::run_delivery_proof_producer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_malformed_delivery_proof_call_case, arb_malformed_delivery_proof_call_case_for_member,
    arb_valid_delivery_proof_call_case, arb_valid_delivery_proof_call_case_for_member,
    arb_valid_delivery_proof_call_case_for_stage,
};

use crate::acceptance::{
    DeliveryProofAcceptanceDeps, DeliveryProofAcceptanceParams, DeliveryProofAcceptancePayload,
    accept_delivery_proof_forms,
};
use crate::declaration::{DeliveryProofInputSlot, DeliveryProofOperationKind};
use crate::error::{
    DeliveryProofError, DeliveryProofErrorConstructorParams, DeliveryProofFailureEnvelope,
    DeliveryProofPreEffectDisposition, DeliveryProofUnconsumedInputs,
};
use crate::port::{
    DeliveryProofInvocationEnvelope, DeliveryProofOperationOutput, ProveMintParams,
    ProveMintPayload, ProveTransferParams, ProveTransferPayload, VerifyDeliveryParams,
    VerifyDeliveryPayload,
};

use self::projections_and_checks::{project_composition_refusal, verify_operation_output};

/// Dispatches the selected [`crate::port::IDeliveryProofPort`] member after enforcing member registration, envelope-operation alignment, and pre-dispatch cross-slot form acceptance (recovering unconsumed single-use inputs by move on every pre-effect refusal), and verifies emitted output forms, `OutputEmission` commit receipts, author-secret usage, and verified settlement bindings fail-closed (`CD-01@v3`, `CD-02@v3`, `CR-09@v3`).
pub fn call_delivery_proof<'a>(
    deps: &'a DeliveryProofCallDeps,
    params: DeliveryProofCallParams,
    payload: DeliveryProofCallPayload,
) -> DeliveryProofCallFuture<'a> {
    Box::pin(async move {
        let Some(registered) = deps.members.get(&params.identifier) else {
            return Err(DeliveryProofError::new(
                DeliveryProofErrorConstructorParams {
                    context: params.error_context(),
                    envelope: DeliveryProofFailureEnvelope::UnselectedMember {
                        disposition: DeliveryProofPreEffectDisposition::ValueRefusal,
                        identifier: params.identifier,
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    },
                },
            ));
        };
        if registered.declaration.identifier() != params.identifier {
            return Err(DeliveryProofError::new(
                DeliveryProofErrorConstructorParams {
                    context: params.error_context(),
                    envelope: DeliveryProofFailureEnvelope::UnselectedMember {
                        disposition: DeliveryProofPreEffectDisposition::ValueRefusal,
                        identifier: params.identifier,
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    },
                },
            ));
        }
        if payload.operation_kind() != params.plan_params.operation {
            let expected_slot = match params.plan_params.operation {
                DeliveryProofOperationKind::ProveMint
                | DeliveryProofOperationKind::ProveTransfer => {
                    DeliveryProofInputSlot::SingleUseWitness
                }
                DeliveryProofOperationKind::Verify => DeliveryProofInputSlot::DeliveryProof,
            };
            return Err(DeliveryProofError::new(
                DeliveryProofErrorConstructorParams {
                    context: params.error_context(),
                    envelope: DeliveryProofFailureEnvelope::ReceiptForm {
                        expected_slot,
                        violated_relation: None,
                        expected_form: None,
                        actual_form: None,
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    },
                },
            ));
        }
        let accepted_forms = match accept_delivery_proof_forms(
            &DeliveryProofAcceptanceDeps,
            DeliveryProofAcceptanceParams {
                declaration: registered.declaration.clone(),
                plan_params: params.plan_params,
            },
            DeliveryProofAcceptancePayload {
                input_forms: payload.input_form_set(),
                companion_forms: None,
            },
        ) {
            Ok(forms) => forms,
            Err(refusal) => {
                let projection = project_composition_refusal(&refusal);
                return Err(DeliveryProofError::new(
                    DeliveryProofErrorConstructorParams {
                        context: params.error_context(),
                        envelope: DeliveryProofFailureEnvelope::ReceiptForm {
                            expected_slot: projection.expected_slot,
                            violated_relation: projection.violated_relation,
                            expected_form: projection.expected_form,
                            actual_form: projection.actual_form,
                            unconsumed_inputs: payload.into_unconsumed_inputs(),
                        },
                    },
                ));
            }
        };

        let port = registered.port.as_ref();
        let DeliveryProofCallPayload { context, envelope } = payload;
        let operation_output = match envelope {
            DeliveryProofInvocationEnvelope::ProveMint(input) => {
                let mint_output = port
                    .prove_mint(
                        ProveMintParams {
                            plan_params: params.plan_params,
                        },
                        ProveMintPayload { context, input },
                    )
                    .await?;
                DeliveryProofOperationOutput::MintProof(mint_output)
            }
            DeliveryProofInvocationEnvelope::ProveTransfer(input) => {
                let transfer_output = port
                    .prove_transfer(
                        ProveTransferParams {
                            plan_params: params.plan_params,
                        },
                        ProveTransferPayload { context, input },
                    )
                    .await?;
                DeliveryProofOperationOutput::TransferProof(transfer_output)
            }
            DeliveryProofInvocationEnvelope::Verify(input) => {
                let verify_output = port
                    .verify(
                        VerifyDeliveryParams {
                            plan_params: params.plan_params,
                        },
                        VerifyDeliveryPayload { context, input },
                    )
                    .await?;
                DeliveryProofOperationOutput::VerifiedDelivery(verify_output)
            }
        };
        if let Err(projection) =
            verify_operation_output(params.plan_params, &accepted_forms, &operation_output)
        {
            return Err(DeliveryProofError::new(
                DeliveryProofErrorConstructorParams {
                    context: params.error_context(),
                    envelope: DeliveryProofFailureEnvelope::ReceiptForm {
                        expected_slot: projection.expected_slot,
                        violated_relation: projection.violated_relation,
                        expected_form: projection.expected_form,
                        actual_form: projection.actual_form,
                        unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
                    },
                },
            ));
        }
        Ok(operation_output)
    })
}
