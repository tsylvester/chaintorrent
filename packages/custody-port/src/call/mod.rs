//! Single `custody-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes alongside `test-support` reusable producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`].
//!
//! This folder owns the sole runtime family call (`call_custody`) for `custody-port` together with its `test-support` reusable producer and consumer contract test runners (`run_custody_producer_contract` and `run_custody_consumer_contract`), keeping callers isolated from `adapter-custody-keyring`, OS keystore handles, filesystem paths, and vendor types.
//! Rationale: pairing each registered `ICustodyPort` handle with its static `CustodyMemberDeclaration` inside `CustodyCallDeps` allows `call_custody` to enforce member selection, execution idempotency-key scope parity, pre-decode `CustodyFamilyInput::project_input_form`, `accept_custody` receipt form admission, and post-invoke `CustodyFamilyOutput::project_output_form` verification uniformly across `Fresh` and `ResumeByKey` envelopes while recovering every unconsumed secret and single-use wrapper by move on pre-custody refusals.
//! Rationale: `run_custody_producer_contract` and `run_custody_consumer_contract` thread active provisioned custody state across per-role lifecycle steps, execute full `PurgeRevokedDeviceCustody` (`entitlement_scope_filter: None`) ahead of fresh-profile `RecoverRootFromHolderSeed` and between seeded passes (where supported), and assign a distinct `StageIdempotencyKey` to every generated invocation because every compliant stateful `ICustodyPort` (`port_substitute` and `adapter-custody-keyring`) refuses reads of unprovisioned records, upgrades carrying unprovisioned commitments, public keys, or headers, finalization of unstaged headers, conflicting `PreserveBindings` root recovery, and conflicting idempotency-key reuse (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//! Every boundary gate enforces `SecretCustodyClass::CustodyProtected` from [`boundary_wrappers::secret_wrapper`], confining `holder_seed`, root authority keys, publisher derivation seeds, and `R_Z`-erased single-use `IssuanceSecretProduct` material strictly to `DeviceRole::Root` while refusing `SecretCustodyClass::MemoryOnly` secrets (`DecryptedCredential`, `PieceGroupKey`, un-erased `C12-MP` `TrapdoorSetupIntermediate` setup `R_Z`, and `Q17g` pairwise `EphemeralPairingSecret` `dk_pair` and coin `m`), OS keystore `WrappingKey` material, and `Q17g` pairwise sync envelopes fail-closed.
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Coupled: `crate::reconcile`
//!
//! Requirements:
//! - `IW-02@v3`
//! - `IW-04@v3`
//! - `IW-05@v3`
//! - `CR-07@v3`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Production family-call wiring, parameter, payload, and signature types (returning `CustodyFamilyOutput` or `CustodyError` directly inside `CustodyCallFuture<'a>` with zero per-function return wrapper):
//!   - `CustodyCallMember` (`Clone`, manual secret-free `std::fmt::Debug`, `Send + Sync + 'static`, omitting `Default` in production, `{ pub declaration: CustodyMemberDeclaration, pub port: std::sync::Arc<dyn ICustodyPort> }` over [`crate::declaration`] and [`crate::port`]), formatting `declaration` without requiring `Debug` on `dyn ICustodyPort`.
//!   - `CustodyCallDeps` (`Clone`, manual secret-free `std::fmt::Debug`, `Send + Sync + 'static`, omitting `Default` in production, `{ pub members: BTreeMap<CustodyIdentifier, CustodyCallMember> }` over [`crate::declaration`]), formatting registered `CustodyIdentifier` keys and member declarations in deterministic `BTreeMap` `Ord` order without `HashMap` or `Debug` bounds on `dyn ICustodyPort`.
//!   - `CustodyCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub identifier: CustodyIdentifier, pub plan_params: CustodyStagePlanParams }` over [`crate::declaration`]).
//!   - `CustodyCallPayload` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `{ pub idempotency_key: StageIdempotencyKey, pub envelope: CustodyInvocationEnvelope }` over [`boundary_wrappers::idempotency_primitives`] and [`crate::port`]), exposing `const fn is_resume_by_key(&self) -> bool`, `operation_kind(&self) -> Option<CustodyOperationKind>`, consuming `into_port_payload(self) -> CustodyPortPayload`, and consuming `into_unconsumed_inputs(self) -> CustodyUnconsumedInputs` over [`crate::error`].
//!   - `CustodyCallReturn` (`pub type CustodyCallReturn = CustodyPortReturn;`, direct two-arm `Result<CustodyFamilyOutput, CustodyError>` alias over [`crate::port`] and [`crate::error`]) and `CustodyCallFn` (`pub type CustodyCallFn = for<'a> fn(&'a CustodyCallDeps, CustodyCallParams, CustodyCallPayload) -> CustodyCallFuture<'a>;`).
//!   - `pub fn call_custody<'a>(deps: &'a CustodyCallDeps, params: CustodyCallParams, payload: CustodyCallPayload) -> CustodyCallFuture<'a>`.
//! - Direct observability on `call_custody`:
//!   - Every family call, including its `ICustodyPort::invoke` port call and any irreversible effect behind it, runs inside a `"custody_port.call_custody"` `tracing` span attached across `.await` via `tracing::Instrument::instrument` with zero span guard held across `.await`.
//!   - The span carries `run_key` (lowercase hex of `payload.idempotency_key.correlation_id()`), `stage_identifier` (lowercase hex of `payload.idempotency_key.stage_identity_digest()`), `member_identifier` and `identifier` (`params.identifier.name()`), `operation_kind`, `device_role`, and `is_resume_by_key`.
//!   - Every exit branch emits one structured outcome event inside that span carrying `duration_micros`, the elapsed time of the call measured with `std::time::Instant` off `wasm32` and `0_u64` on `wasm32`. The success event also carries `operation_kind` and `device_role`.
//!   - Every error event also carries `disposition`, `refusal_detail_kind`, `refusal_detail` (the `CustodyRefusalDetail` rendered as identifiers and form descriptors), `failed_capability`, and `recovery_action`. For a member-source error `refusal_detail_kind` is `"member_source"` and `refusal_detail` is `"opaque_member_source"`, and the source's own text is never emitted.
//!   - A refusal on a reached bound also emits a structured event naming the governing bound in its `setting` field: `MAX_CUSTODY_OPERATION_BLOB_HEADERS`, `MAX_CUSTODY_UPGRADE_HELD_ENVELOPES`, or `MAX_CUSTODY_RECOVERY_ENVELOPES` for a collection, `MIN_SECRET_BYTE_LENGTH` or `MAX_SECRET_BYTE_LENGTH` for a secret byte length, and `MIN_SINGLE_USE_BYTE_LENGTH` or `MAX_SINGLE_USE_BYTE_LENGTH` for a single-use byte length.
//!   - `#[cfg(test)]` verification of the span, every outcome event, and every `setting` event is exclusively via `telemetry_capture::capture::arm`, with zero local subscriber, warm-up loop, or harness.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Contract-runner sample-budget constants: `DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT` (`8_u32`), `MIN_CUSTODY_CONTRACT_SAMPLE_COUNT` (`1_u32`), and `MAX_CUSTODY_CONTRACT_SAMPLE_COUNT` (`64_u32`, bounding per-run seeded generation so oversized counts fail closed with a typed contract error).
//!   - Unit closed-set contract-check and case-expectation identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` via exhaustive `match`:
//!     - `CustodyProducerContractCheck` (`EmittedFormMatchesAcceptance`, `BlobHeaderWireRoundTrip`, `ProductWrapperReceiptDecode`, `CustodyProtectedMaterialClass`, spellings `"emitted_form_matches_acceptance"`, `"blob_header_wire_round_trip"`, `"product_wrapper_receipt_decode"`, `"custody_protected_material_class"`).
//!     - `CustodyConsumerContractCheck` (`AcceptedInputSucceeds`, `UnacceptedDescriptorRefused`, `BoundaryThresholdEnforced`, `MalformedEncodingValueRefusal`, `UnconsumedWrapperRecovery`, spellings `"accepted_input_succeeds"`, `"unaccepted_descriptor_refused"`, `"boundary_threshold_enforced"`, `"malformed_encoding_value_refusal"`, `"unconsumed_wrapper_recovery"`).
//!     - `CustodyConsumerCaseExpectation` (`AcceptValid`, `RefuseWithValueDisposition`, spellings `"accept_valid"`, `"refuse_with_value_disposition"`).
//!   - Reusable four-slot producer-contract runner `run_custody_producer_contract<'a>(deps: &'a CustodyProducerContractDeps, params: CustodyProducerContractParams, payload: CustodyProducerContractPayload) -> CustodyProducerContractFuture<'a>` (`CustodyProducerContractFn`, `CustodyProducerContractReturn = Result<CustodyProducerContractSuccessReturn, CustodyProducerContractError>`):
//!     - `CustodyProducerSampleCase` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `PartialEq`, `Eq`, `{ pub case_index: u32, pub params: CustodyCallParams, pub payload: CustodyCallPayload }`), carrying persisted regression fixtures and caller-supplied valid fixtures (such as cryptographically wrapped `HeldEnvelopeUpgradeTarget` or `ML-DSA-87`-signed `ExplicitRotation` recovery cases) by move without cloning single-use wrappers.
//!     - `CustodyProducerContractDeps` (`Clone`, `Debug`, `{ pub call_deps: CustodyCallDeps }`), `CustodyProducerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub identifier: CustodyIdentifier, pub seed: u64, pub sample_count: u32 }`), and `CustodyProducerContractPayload` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `{ pub regression_cases: Vec<CustodyProducerSampleCase>, pub supplemental_valid_cases: Vec<CustodyProducerSampleCase> }`).
//!     - `CustodyProducerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub replayed_regression_count: u32, pub supplemental_case_count: u32, pub generated_sample_count: u32, pub verified_output_count: u32 }`) and `CustodyProducerFailureSummary` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub check: CustodyProducerContractCheck, pub identifier: CustodyIdentifier, pub operation_kind: CustodyOperationKind, pub device_role: DeviceRole, pub case_index: u32 }`).
//!     - Uniquely owned secret-free thread-safe error `CustodyProducerContractError` (`Debug`, `PartialEq`, `Eq`, `std::fmt::Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, boxing multi-field callee errors and form descriptors below Clippy's `result_large_err` and `large_enum_variant` ceilings):
//!       - Parameter, registration, acceptance, and call variants: `SampleCountOutOfBounds { actual_count: u32, min_count: u32, max_count: u32 }`, `UnregisteredMember { identifier: CustodyIdentifier }`, `Acceptance(Box<CustodyCompositionRefusal>)` ([`crate::acceptance`]), `Call { summary: CustodyProducerFailureSummary, source: CustodyError }` ([`crate::error`]), and `OutputFormMismatch { summary: CustodyProducerFailureSummary, expected_form: Box<CustodyOutputFormDescriptor>, actual_form: Box<CustodyOutputFormDescriptor> }` ([`crate::declaration`]).
//!       - Output receipt-decoder and custody-class variants: `BlobHeaderCodec { summary: CustodyProducerFailureSummary, source: Box<CustodyDeclarationError> }` ([`crate::declaration`]), `DeploymentIdentityDecode { summary: CustodyProducerFailureSummary, source: Box<DeploymentIdentityError> }` ([`protocol_products::deployment_identity`]), `KeyCommitmentDecode { summary: CustodyProducerFailureSummary, source: Box<KeyCommitmentError> }` ([`protocol_products::key_commitment`]), `CredentialFormsDecode { summary: CustodyProducerFailureSummary, source: Box<CredentialFormsError> }` ([`protocol_products::credential_forms`]), `EnvelopeFormsDecode { summary: CustodyProducerFailureSummary, source: Box<EnvelopeFormsError> }` ([`protocol_products::envelope_and_pop_forms`]), and `SecretCustodyViolation { summary: CustodyProducerFailureSummary, source: SecretWrapperError }` ([`boundary_wrappers::secret_wrapper`]).
//!   - Reusable four-slot consumer-contract runner `run_custody_consumer_contract<'a>(deps: &'a CustodyConsumerContractDeps, params: CustodyConsumerContractParams, payload: CustodyConsumerContractPayload) -> CustodyConsumerContractFuture<'a>` (`CustodyConsumerContractFn`, `CustodyConsumerContractReturn = Result<CustodyConsumerContractSuccessReturn, CustodyConsumerContractError>`):
//!     - `CustodyConsumerSampleCase` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `PartialEq`, `Eq`, `{ pub case_index: u32, pub check: CustodyConsumerContractCheck, pub expectation: CustodyConsumerCaseExpectation, pub params: CustodyCallParams, pub payload: CustodyCallPayload, pub expected_unconsumed_inputs: CustodyUnconsumedInputs }`).
//!     - `CustodyConsumerContractDeps` (`Clone`, `Debug`, `{ pub call_deps: CustodyCallDeps }`), `CustodyConsumerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub identifier: CustodyIdentifier, pub seed: u64, pub sample_count: u32 }`), and `CustodyConsumerContractPayload` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `{ pub regression_cases: Vec<CustodyConsumerSampleCase>, pub supplemental_cases: Vec<CustodyConsumerSampleCase> }`).
//!     - `CustodyConsumerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub replayed_regression_count: u32, pub supplemental_case_count: u32, pub accepted_case_count: u32, pub refused_descriptor_count: u32, pub boundary_check_count: u32, pub malformed_refusal_count: u32 }`) and `CustodyConsumerFailureSummary` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub check: CustodyConsumerContractCheck, pub identifier: CustodyIdentifier, pub operation_kind: CustodyOperationKind, pub device_role: DeviceRole, pub case_index: u32 }`).
//!     - Uniquely owned secret-free thread-safe error `CustodyConsumerContractError` (`Debug`, `PartialEq`, `Eq`, `std::fmt::Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!       `SampleCountOutOfBounds { actual_count: u32, min_count: u32, max_count: u32 }`, `UnregisteredMember { identifier: CustodyIdentifier }`, `AcceptedCaseFailed { summary: CustodyConsumerFailureSummary, source: CustodyError }`, `RefusalCaseSucceeded { summary: CustodyConsumerFailureSummary, unexpected_operation: CustodyOperationKind }`, `UnexpectedFailureDisposition { summary: CustodyConsumerFailureSummary, actual_disposition: CustodyDisposition, source: CustodyError }`, and `UnconsumedInputsMismatch { summary: CustodyConsumerFailureSummary, expected_inputs: Box<CustodyUnconsumedInputs>, actual_inputs: Box<CustodyUnconsumedInputs> }`.
//!   - Owned-object `*Overrides` (`#[derive(Default)]`) and `build_*` builders plus standalone function mocks:
//!     - Family-call builders: `CustodyCallMemberOverrides` and `build_custody_call_member(port: std::sync::Arc<dyn ICustodyPort>, overrides: CustodyCallMemberOverrides) -> CustodyCallMember` (taking handed `port` ahead of `overrides`, with zero stateless `ICustodyPort` stub because stateful substitution lives in sibling `port_substitute`), `CustodyCallDepsOverrides` and `build_custody_call_deps`, `CustodyCallParamsOverrides` and `build_custody_call_params`, and `CustodyCallPayloadOverrides` and `build_custody_call_payload`.
//!     - Producer and consumer contract builders: `*Overrides` and `build_*` builders for `CustodyProducerSampleCase`, `CustodyProducerContractDeps`, `CustodyProducerContractParams`, `CustodyProducerContractPayload`, `CustodyProducerContractSuccessReturn`, `CustodyProducerFailureSummary`, `CustodyConsumerSampleCase`, `CustodyConsumerContractDeps`, `CustodyConsumerContractParams`, `CustodyConsumerContractPayload`, `CustodyConsumerContractSuccessReturn`, and `CustodyConsumerFailureSummary`.
//!     - Standalone function mocks: `mock_call_custody` (implementing `CustodyCallFn` with identical signature and zero extra parameters, returning a ready `CustodyCallFuture` resolving to `Ok(CustodyFamilyOutput)` built for `params.plan_params.operation_kind()` via [`crate::port`] response builders), `mock_run_custody_producer_contract` (implementing `CustodyProducerContractFn`), and `mock_run_custody_consumer_contract` (implementing `CustodyConsumerContractFn`).
//!
//! Branches (`CustodyCallParams` canonical `Ord` ordering):
//! - `BRANCH-CALL-PARAMS-ORDER`: Condition: `CustodyCallParams` instances differing in `identifier` or `plan_params` fields are compared via `Ord::cmp` and inserted into `BTreeSet`. Decision: derived `Ord` orders deterministically by `CustodyIdentifier` then `CustodyStagePlanParams` in declared field order without `HashSet` or `HashMap`. Dependency: `Ord::cmp` on `CustodyIdentifier` and `CustodyStagePlanParams` from [`crate::declaration`]. Outcome: `Ord::cmp` and `BTreeSet` iteration order match deterministically across runs.
//!
//! Branches (`CustodyCallPayload::is_resume_by_key`, `CustodyCallPayload::operation_kind`, `CustodyCallPayload::into_port_payload`, and `CustodyCallPayload::into_unconsumed_inputs`):
//! - `BRANCH-CALL-PAYLOAD-PROJECTIONS-AND-CONVERSIONS`:
//!   Condition: `CustodyCallPayload` is queried via `is_resume_by_key(&self)` or `operation_kind(&self)`, or consumed via `into_port_payload(self)` or `into_unconsumed_inputs(self)`.
//!   Decision: delegates `is_resume_by_key` and `operation_kind` to `self.envelope`, moves `{ idempotency_key, envelope }` into `CustodyPortPayload` without copying secret buffers on `into_port_payload`, and delegates `into_unconsumed_inputs` to `self.envelope.into_unconsumed_inputs()` recovering every `SecretWrapper`, `EnvelopeSecretKeyProduct`, `IssuanceSecretProduct`, and `SingleUseWrapper` by move (`IW-02`, `IW-04`, `CR-07`).
//!   Dependency: `CustodyInvocationEnvelope::is_resume_by_key`, `CustodyInvocationEnvelope::operation_kind`, `CustodyInvocationEnvelope::into_unconsumed_inputs`, and `CustodyPortPayload` from [`crate::port`].
//!   Outcome: returns the exact boolean resume flag, `Option<CustodyOperationKind>`, moved `CustodyPortPayload`, or moved `CustodyUnconsumedInputs`.
//!
//! Branches (`CustodyCallMember`, `CustodyCallDeps`, and `CustodyCallPayload` secret-free `Debug` formatting and test-configuration equality):
//! - `BRANCH-CALL-DIAGNOSTIC-DEBUG-SECRET-FREE`:
//!   Condition: `CustodyCallMember`, `CustodyCallDeps`, or `CustodyCallPayload` is formatted via `std::fmt::Debug` (and `CustodyCallPayload` is compared under `#[cfg(any(test, feature = "test-support"))]` `PartialEq::eq`).
//!   Decision: formats `CustodyCallMember` and `CustodyCallDeps` from `CustodyMemberDeclaration` and `BTreeMap` `CustodyIdentifier` keys alone without requiring `Debug` on `dyn ICustodyPort`, formats `CustodyCallPayload` from `StageIdempotencyKey` and `CustodyInvocationEnvelope`'s form-descriptor-only `Debug` output without reading or emitting any raw secret byte (`CR-07`), and under test configuration compares `CustodyCallPayload` via constant-time wrapper equality.
//!   Dependency: `CustodyMemberDeclaration::fmt` from [`crate::declaration`], `StageIdempotencyKey::fmt` from [`boundary_wrappers::idempotency_primitives`], and `CustodyInvocationEnvelope::fmt` from [`crate::port`].
//!   Outcome: writes secret-free diagnostic text and evaluates deterministic test equality.
//!
//! Branches (`call_custody`):
//! Every branch below emits its outcome event, and any `setting` event, inside `"custody_port.call_custody"` as the direct observability contract states, verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER@v2`:
//!   Condition: `deps.members.get(&params.identifier)` returns `None`, or the registered `CustodyCallMember`'s `declaration.identifier()` differs from `params.identifier`.
//!   Decision: refuses dispatching to an unselected or miskeyed `CustodyIdentifier` ahead of any port call and recovers all unconsumed secret and single-use wrappers from `payload` by move (`IW-02`, `CR-07`).
//!   Dependency: `BTreeMap::get`, `CustodyMemberDeclaration::identifier` from [`crate::declaration`], `CustodyCallPayload::into_unconsumed_inputs`, and `CustodyError::new` from [`crate::error`].
//!   Outcome: returns `CustodyCallFuture` resolving to `Err(CustodyError)` (`CustodyDisposition::ValueRefusal`, `CustodyRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, moved `CustodyUnconsumedInputs`).
//! - `BRANCH-CALL-REFUSE-INVALID-EXECUTION-IDEMPOTENCY-KEY@v2`:
//!   Condition: `params.identifier` resolves to a matching `CustodyCallMember`, and either `params.plan_params`'s `execution_scope` is `Some(expected_scope)` with `payload.idempotency_key.scope_kind() != expected_scope.into_scope_kind()` or `execution_scope` is `None` (`ReadCustodiedMaterial`) with `payload.idempotency_key.scope_kind()` equal to `IdempotencyScopeKind::SagaRun`, `IdempotencyScopeKind::SagaCompensation`, or `IdempotencyScopeKind::SagaFinalizer`.
//!   Decision: refuses run-level `SagaRun` keys and scope-mismatched execution keys ahead of receipt projection or port execution, preserving all unconsumed secret and single-use wrappers by move (`IW-02`, `CR-07`).
//!   Dependency: [`crate::declaration`] plan-parameter accessors, `StageIdempotencyKey::scope_kind` and `ExecutionIdempotencyScopeKind::into_scope_kind` from [`boundary_wrappers::idempotency_primitives`], `CustodyCallPayload::into_unconsumed_inputs`, and `CustodyError::new` from [`crate::error`].
//!   Outcome: returns `CustodyCallFuture` resolving to `Err(CustodyError)` (`CustodyDisposition::ValueRefusal`, `CustodyRefusalDetail::InvalidExecutionIdempotencyKey { key: payload.idempotency_key }`, moved `CustodyUnconsumedInputs`).
//! - `BRANCH-CALL-REFUSE-READ-ONLY-RESUME-BY-KEY@v2`:
//!   Condition: member lookup and key scope hold, `payload.envelope` is `CustodyInvocationEnvelope::ResumeByKey`, and `params.plan_params`'s `CustodyOperationKind` has `effect_profile() == CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect` (`ReadCustodiedMaterial`).
//!   Decision: refuses key-only in-flight custody resume on non-irreversible read-only calls that never enter durable idempotency store custody (`IW-02`, `CR-07`).
//!   Dependency: `CustodyOperationKind::effect_profile` from [`crate::declaration`] and `CustodyError::new` from [`crate::error`].
//!   Outcome: returns `CustodyCallFuture` resolving to `Err(CustodyError)` (`CustodyDisposition::ValueRefusal`, `CustodyRefusalDetail::MissingInFlightResumeRecord { key: payload.idempotency_key }`, empty `CustodyUnconsumedInputs`).
//! - `BRANCH-CALL-REFUSE-RESUME-PLAN-UNACCEPTED-BY-DECLARATION@v2`:
//!   Condition: member lookup and key scope hold, `payload.envelope` is `CustodyInvocationEnvelope::ResumeByKey` on an irreversible operation, and `member.declaration` does not admit `params.plan_params`'s operation, `DeviceRole`, `WrappingKeyProtectionKind`, `CustodyKdfProfile`, `CustodyUserPresenceMode`, or `CustodyCrashRepetitionBehavior` posture.
//!   Decision: enforces member-declaration plan admission on `ResumeByKey` envelopes before reaching the port, attributing the leading input slot of `operation_kind.accepted_input_slots()` (or `CustodyInputSlot::BlobHeader` when empty) (`IW-02`, `IW-05`).
//!   Dependency: [`crate::declaration`] declaration, crash-repetition, and operation-slot accessors, plus `CustodyError::new` from [`crate::error`].
//!   Outcome: returns `CustodyCallFuture` resolving to `Err(CustodyError)` (`CustodyDisposition::ValueRefusal`, `CustodyRefusalDetail::ReceiptFormRefusal { refused_slot: CustodyRefusedSlot::Input(input_slot), operation_kind }`, empty `CustodyUnconsumedInputs`).
//! - `BRANCH-CALL-REFUSE-FRESH-INPUT-FORM-PROJECTION@v2`:
//!   Condition: member lookup and key scope hold, `payload.envelope` is `CustodyInvocationEnvelope::Fresh(ref input)`, and `input.project_input_form(CustodyInputFormProjectionParams { plan_params: params.plan_params })` returns `Err(boxed_detail)`.
//!   Decision: refuses mismatched operation kinds, `DeviceRole` confinement violations, `SecretCustodyClass::MemoryOnly` wrappers (`DecryptedCredential`, `PieceGroupKey`, un-erased `C12-MP` setup `R_Z`, `Q17g` `dk_pair` and coin `m`), `Q17g` pairwise pairing keys or sync envelopes, `WrappingKey` blob persistence, collection-bound violations, and intra-form slot-relation refusals before decoding private encodings while preserving the projected `PreCustodyRefusalDetail` and recovering all unconsumed wrappers by move (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `CustodyFamilyInput::project_input_form` from [`crate::port`], `CustodyRefusalDetail::into_narrowing` and `CustodyError::new` from [`crate::error`], and `CustodyCallPayload::into_unconsumed_inputs`.
//!   Outcome: returns `CustodyCallFuture` resolving to `Err(CustodyError)` (`CustodyDisposition::ValueRefusal`, intact projected `CustodyRefusalDetail`, moved `CustodyUnconsumedInputs`).
//! - `BRANCH-CALL-REFUSE-FRESH-ACCEPTANCE@v2`:
//!   Condition: `payload.envelope` is `CustodyInvocationEnvelope::Fresh(ref input)`, `input.project_input_form(...)` returns `Ok(input_form)`, and `accept_custody(&CustodyAcceptanceDeps, CustodyAcceptanceParams { declaration: member.declaration.clone(), plan_params: params.plan_params }, acceptance_payload)` over `input_form`, `observed_key_scope` (`Some(scope)` when `execution_scope` is `Some`, `None` on `ReadCustodiedMaterial`), and inspected `SecretWrapper` and `EnvelopeSecretKeyProduct` descriptors returns `Err(composition_refusal)`.
//!   Decision: enforces pre-decode family acceptance against `member.declaration` on receipt, exhaustively mapping `CustodyCompositionRefusal::Declaration(err)` to `CustodyRefusalDetail::Declaration(err)`, `CustodyCompositionRefusal::IdempotencyScopeMismatch { .. }` to `CustodyRefusalDetail::InvalidExecutionIdempotencyKey { key: payload.idempotency_key }`, and every unsupported-capability, parameter-mismatch, crash-repetition, or descriptor-bound variant to `CustodyRefusalDetail::ReceiptFormRefusal { refused_slot: CustodyRefusedSlot::Input(attributed_slot), operation_kind }` while recovering all unconsumed wrappers by move (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `accept_custody` from [`crate::acceptance`], `SecretWrapper::form_descriptor` from [`boundary_wrappers::secret_wrapper`], `EnvelopeSecretKeyProduct::form_descriptor` from [`protocol_products::envelope_and_pop_forms`], `CustodyCallPayload::into_unconsumed_inputs`, and `CustodyError::new` from [`crate::error`].
//!   Outcome: returns `CustodyCallFuture` resolving to `Err(CustodyError)` (`CustodyDisposition::ValueRefusal`, mapped `CustodyRefusalDetail`, moved `CustodyUnconsumedInputs`).
//! - `BRANCH-CALL-PROPAGATE-PORT-ERROR-INTACT@v2`:
//!   Condition: pre-invoke member selection, key-scope, and (`Fresh` or `ResumeByKey`) acceptance gates pass, and `member.port.invoke(CustodyPortParams { plan_params: params.plan_params }, payload.into_port_payload()).await` returns `Err(port_error)`.
//!   Decision: surfaces the member's `CustodyError` unchanged, preserving its `CustodyDisposition`, any opaque member error source for `downcast_member_source::<E>()`, any `CustodyRefusalDetail`, and any unconsumed secret and single-use wrappers (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `ICustodyPort::invoke` from [`crate::port`].
//!   Outcome: returns `Err(port_error)` unchanged.
//! - `BRANCH-CALL-REFUSE-MALFORMED-OR-MISMATCHED-EMITTED-OUTPUT@v2`:
//!   Condition: `member.port.invoke(...).await` returns `Ok(output)`, and either `output.project_output_form(CustodyOutputFormProjectionParams { plan_params: params.plan_params })` returns `Err(boxed_detail)` or `Ok(actual_output_form)` disagrees with the `CustodyOutputFormDescriptor` computed by `accept_custody` on `Fresh` (or disagrees with `operation_kind` or `emitted_blob_version` on `ResumeByKey`).
//!   Decision: refuses non-conforming or contract-drifted member outputs fail-closed, pairing the projected or `ReceiptFormRefusal` output detail with `PreCustodyDisposition::ValueRefusal` on non-irreversible `ReadCustodiedMaterial` and with `PostCustodyDisposition::SettledPostEffect` (`CustodyDisposition::SettledPostEffectFailure`) on irreversible operations whose port call already settled (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `CustodyFamilyOutput::project_output_form` from [`crate::port`], `CustodyOperationKind::effect_profile` and `CustodyOperationKind::emitted_output_slots` from [`crate::declaration`], and `CustodyError::new` from [`crate::error`].
//!   Outcome: returns `Err(CustodyError)` with `ValueRefusal` (on `ReadCustodiedMaterial`) or `SettledPostEffectFailure` (on irreversible operations) and empty `CustodyUnconsumedInputs`.
//! - `BRANCH-CALL-FRESH-AND-RESUME-SUCCESS@v2`:
//!   Condition: pre-invoke validation succeeds (on `Fresh` or `ResumeByKey`), `member.port.invoke(...).await` returns `Ok(output)`, and `output.project_output_form(...)` returns `Ok(actual_output_form)` matching the `CustodyOutputFormDescriptor` expected for the stage plan and member declaration.
//!   Decision: admits the verified `CustodyFamilyOutput` across the family boundary without unwrapping or copying secret wrappers (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `ICustodyPort::invoke` and `CustodyFamilyOutput::project_output_form` from [`crate::port`].
//!   Outcome: returns `Ok(output)` directly.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` contract closed-set `Ord`, `ALL`, `name`, and contract-error `Display` and `Error::source`):
//! - `BRANCH-CONTRACT-CLOSED-SET-ORDER-AND-SPELLING`:
//!   Condition: `ALL` on `CustodyProducerContractCheck`, `CustodyConsumerContractCheck`, and `CustodyConsumerCaseExpectation` is queried via `name(self)` and compared across adjacent pairs and `BTreeSet` insertion, and ordered contract records (`CustodyProducerContractParams`, `CustodyProducerContractSuccessReturn`, `CustodyProducerFailureSummary`, `CustodyConsumerContractParams`, `CustodyConsumerContractSuccessReturn`, `CustodyConsumerFailureSummary`) are compared across single-field differences and `BTreeSet` insertion.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling, and derived `Ord` ranks every unit closed set in strictly ascending `ALL` order and every ordered contract record deterministically by fields in declared order without `HashSet` or `HashMap`.
//!   Dependency: `Ord::cmp` and `<Identifier>::name`.
//!   Outcome: returns distinct static spellings, and `ALL` and `BTreeSet` iteration orders match deterministically across runs.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`:
//!   Condition: any variant of `CustodyProducerContractError` or `CustodyConsumerContractError` is formatted through `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free check identifiers (`name()`), operation and role spellings, sample bounds, and form-descriptor summaries without reading or emitting any raw secret byte (`CR-07`), and surfaces the underlying `CustodyCompositionRefusal`, `CustodyError`, `CustodyDeclarationError`, `DeploymentIdentityError`, `KeyCommitmentError`, `CredentialFormsError`, `EnvelopeFormsError`, or `SecretWrapperError` via `Some(...)` on callee-error variants and `None` on local parameter, registration, mismatch, or unexpected-success variants.
//!   Dependency: `<Identifier>::name`, `CustodyError::fmt` from [`crate::error`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and returns `Some(&dyn std::error::Error)` on callee-error arms and `None` on local arms.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_custody_producer_contract`):
//! - `BRANCH-PRODUCER-CONTRACT-REFUSE-INVALID-BOUNDS-OR-MEMBER`:
//!   Condition: `params.sample_count < MIN_CUSTODY_CONTRACT_SAMPLE_COUNT` (`0_u32`), `params.sample_count > MAX_CUSTODY_CONTRACT_SAMPLE_COUNT` (`> 64_u32`), or `deps.call_deps.members.get(&params.identifier)` is `None` or carries a mismatched `declaration.identifier()`.
//!   Decision: refuses out-of-bounds sample budgets or unregistered member identifiers ahead of regression replay and seeded sample generation.
//!   Dependency: `BTreeMap::get` and `CustodyMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(CustodyProducerContractError::SampleCountOutOfBounds { .. })` or `Err(CustodyProducerContractError::UnregisteredMember { identifier: params.identifier })`.
//! - `BRANCH-PRODUCER-CONTRACT-CALL-OR-ACCEPTANCE-FAILURE@v2`:
//!   Condition: sample bounds and member registration hold, and a replayed `CustodyProducerSampleCase` in `payload.regression_cases` (replayed ahead of `payload.supplemental_valid_cases` and seeded generation), a supplemental valid case, or a seeded stateful lifecycle sample (including pre-recovery and end-of-pass `PurgeRevokedDeviceCustody`) across `member.declaration`'s `supported_operations` and `supported_device_roles` fails `accept_custody` or returns `Err(err)` from `call_custody`.
//!   Decision: halts at the failing case and pairs the intact `CustodyCompositionRefusal` or `CustodyError` with its secret-free `CustodyProducerFailureSummary` (`IW-02`, `IW-04`, `IW-05`).
//!   Dependency: `accept_custody` from [`crate::acceptance`] and `call_custody`.
//!   Outcome: returns `Err(CustodyProducerContractError::Acceptance(..))` or `Err(CustodyProducerContractError::Call { summary, source: err })`.
//! - `BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-FAILURE`:
//!   Condition: `call_custody` returns `Ok(output)`, and `output.project_output_form(...)` disagrees with `accept_custody`'s computed `CustodyOutputFormDescriptor`, an emitted `CustodyBlobHeader` fails `encode_wire` / `decode_wire` round-trip or version/identifier/role parity, an emitted boundary product wrapper (`PrincipalId`, `DeploymentId`, `ParameterSetDigest`, `EntitlementId`, `IntervalIndex`, `HandshakeKeyCommitment`, `PqKeyCommitment`, `IssuanceSecretProduct`, `EnvelopePublicKeyProduct`, `EnvelopeSecretKeyProduct`, or `EnvelopeProduct`) fails `decode_receipt`, or an emitted secret wrapper fails `expose_for_custody` (`SecretCustodyClass::CustodyProtected`).
//!   Decision: refuses non-conforming member outputs against the owning product packages' receipt decoders and custody-class invariants (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `CustodyFamilyOutput::project_output_form` from [`crate::port`], `CustodyBlobHeader::decode_wire` from [`crate::declaration`], `SecretWrapper::expose_for_custody` from [`boundary_wrappers::secret_wrapper`], and product `decode_receipt` and `expose_for_custody` checks across [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(CustodyProducerContractError)` (`OutputFormMismatch`, `BlobHeaderCodec`, `DeploymentIdentityDecode`, `KeyCommitmentDecode`, `CredentialFormsDecode`, `EnvelopeFormsDecode`, or `SecretCustodyViolation`).
//! - `BRANCH-PRODUCER-CONTRACT-ALL-CHECKS-PASS@v2`:
//!   Condition: every replayed `payload.regression_cases` fixture, every `payload.supplemental_valid_cases` fixture, and every seeded stateful lifecycle pass across `member.declaration`'s `supported_operations` and `supported_device_roles` passes all four `CustodyProducerContractCheck` checks.
//!   Per seeded pass and supported `DeviceRole`, the pass sequences `ProvisionRootAuthority` -> `ProvisionDeviceAndEnvelopeSecrets` -> `StoreErasedRzIssuanceSecret` -> `PersistEntitlementEnvelope` -> `ReadCustodiedMaterial` strictly over active provisioned records -> `VerifyAndStageInPlaceUpgrade` threading active commitments, keys, headers, and held envelopes -> `FinalizeVerifiedUpgrade` threading returned staged and superseded headers -> full `PurgeRevokedDeviceCustody` (`entitlement_scope_filter: None`) ahead of fresh-profile `RecoverRootFromHolderSeed` -> end-of-pass `PurgeRevokedDeviceCustody` (`entitlement_scope_filter: None`), using standalone declaration-valid fallback only when provisioning, storage, or recovery operations are unsupported for that role, and assigning a distinct `StageIdempotencyKey` per generated invocation.
//!   Decision: accumulates executed case and verified output totals via checked `u32::checked_add` arithmetic (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `call_custody`, `accept_custody` from [`crate::acceptance`], `CustodyBlobHeader::decode_wire` from [`crate::declaration`], and product `decode_receipt` and `expose_for_custody` checks across [`boundary_wrappers::secret_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Ok(CustodyProducerContractSuccessReturn)`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_custody_consumer_contract`):
//! - `BRANCH-CONSUMER-CONTRACT-REFUSE-INVALID-BOUNDS-OR-MEMBER`:
//!   Condition: `params.sample_count < MIN_CUSTODY_CONTRACT_SAMPLE_COUNT`, `params.sample_count > MAX_CUSTODY_CONTRACT_SAMPLE_COUNT`, or `deps.call_deps.members.get(&params.identifier)` is `None` or carries a mismatched `declaration.identifier()`.
//!   Decision: refuses out-of-bounds sample budgets or unregistered member identifiers ahead of regression replay and seeded generation.
//!   Dependency: `BTreeMap::get` and `CustodyMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(CustodyConsumerContractError::SampleCountOutOfBounds { .. })` or `Err(CustodyConsumerContractError::UnregisteredMember { identifier: params.identifier })`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-CASE-FAILURE@v2`:
//!   Condition: an `AcceptValid` case (from `payload.regression_cases` replayed first, `payload.supplemental_cases`, stateful at-bound boundary fixtures, or seeded stateful lifecycle valid form and related multi-input tuples across `member.declaration`'s `supported_operations` and `supported_device_roles`) returns `Err(err)` from `call_custody`.
//!   Decision: halts immediately and surfaces `err` intact alongside its secret-free `CustodyConsumerFailureSummary` (`IW-02`, `IW-04`, `IW-05`).
//!   Dependency: `call_custody`.
//!   Outcome: returns `Err(CustodyConsumerContractError::AcceptedCaseFailed { summary, source: err })`.
//! - `BRANCH-CONSUMER-CONTRACT-REFUSAL-CASE-UNEXPECTED-SUCCESS-OR-DISPOSITION`:
//!   Condition: a `RefuseWithValueDisposition` case (covering unaccepted closed form-descriptor variants, `SecretCustodyClass::MemoryOnly` secrets, OS keystore `WrappingKey`, `Q17g` pairwise `MlKem1024Pairwise` and `MlKem1024P384Pairwise` keys and sync envelopes, `Reader` `Root`-only operations and records, `SagaRun` or mismatched key scopes, `ReadCustodiedMaterial` `ResumeByKey`, just-outside-bound collection sizes, `arb_malformed_*` product encodings under accepted descriptors, or mismatched cross-slot `ParameterSetDigest` and `PrincipalId` payload values) returns `Ok(output)` or returns `Err(err)` with `err.disposition() != CustodyDisposition::ValueRefusal`.
//!   Decision: refuses any consumer accepting an invalid descriptor, out-of-bounds input, or malformed encoding, or classifying a pre-effect input refusal outside `CustodyDisposition::ValueRefusal` (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `call_custody` and `CustodyError::disposition` from [`crate::error`].
//!   Outcome: returns `Err(CustodyConsumerContractError::RefusalCaseSucceeded { summary, unexpected_operation: output.operation_kind() })` or `Err(CustodyConsumerContractError::UnexpectedFailureDisposition { summary, actual_disposition: err.disposition(), source: err })`.
//! - `BRANCH-CONSUMER-CONTRACT-UNCONSUMED-RECOVERY-MISMATCH`:
//!   Condition: a `RefuseWithValueDisposition` case returns `Err(err)` with `err.disposition() == CustodyDisposition::ValueRefusal`, and `err.into_unconsumed_inputs()` differs under constant-time equality from the expected twin `CustodyUnconsumedInputs` (`SecretWrapper`, `EnvelopeSecretKeyProduct`, `IssuanceSecretProduct`, and `SingleUseWrapper` slots).
//!   Decision: refuses any consumer or boundary path that drops, consumes, or alters move-only single-use or secret wrappers on a `ValueRefusal` (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `CustodyError::into_unconsumed_inputs` and `CustodyUnconsumedInputs::eq` from [`crate::error`], plus `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(CustodyConsumerContractError::UnconsumedInputsMismatch { summary, expected_inputs, actual_inputs })`.
//! - `BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-PASS@v2`:
//!   Condition: every replayed `payload.regression_cases` fixture, every `payload.supplemental_cases` fixture, every accepted valid form and related multi-input combination, every unaccepted closed descriptor variant, every at-bound acceptance and just-outside-bound refusal threshold, and every `arb_malformed_*` and relational-mismatch `ValueRefusal` with unconsumed-wrapper recovery case passes all five `CustodyConsumerContractCheck` checks.
//!   Seeded `AcceptValid` passes apply the same per-role stateful lifecycle sequencing and between-pass full `PurgeRevokedDeviceCustody` (`entitlement_scope_filter: None`) cleanup as `run_custody_producer_contract`, thread live provisioned custody into every at-bound `AcceptValid` boundary check (including 256-envelope `VerifyAndStageInPlaceUpgrade`, pre-purged 256-envelope `RecoverRootFromHolderSeed`, staged `FinalizeVerifiedUpgrade`, and active `PurgeRevokedDeviceCustody`), and assign a distinct `StageIdempotencyKey` to every generated invocation.
//!   Decision: accumulates executed check totals via checked `u32::checked_add` arithmetic (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
//!   Dependency: `call_custody`, `CustodyError::into_unconsumed_inputs` from [`crate::error`], `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`], and `arb_*` / `arb_malformed_*` generators across [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Ok(CustodyConsumerContractSuccessReturn)`.

#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_boundary;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_cases;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_excluded;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_malformed;
#[cfg(any(test, feature = "test-support"))]
mod contract_lifecycle;
#[cfg(any(test, feature = "test-support"))]
mod contract_lifecycle_builders;
#[cfg(any(test, feature = "test-support"))]
mod contract_lifecycle_upgrade;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer_verify;
#[cfg(any(test, feature = "test-support"))]
mod contract_samples;
#[cfg(any(test, feature = "test-support"))]
mod contract_traits;
mod dispatch;
mod dispatch_mapping;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_functions;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_invoke_and_output;
#[cfg(test)]
mod test_call_pre_invoke;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_contract_types_and_mocks;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_stateful_contracts;
#[cfg(test)]
mod test_stateful_port;
#[cfg(test)]
mod test_stateful_port_lifecycle;
#[cfg(test)]
mod test_support_port;
#[cfg(test)]
mod test_support_port_reads;
#[cfg(test)]
mod test_support_port_responses;
#[cfg(test)]
mod test_telemetry_harness;

use crate::port::CustodyCallFuture;

pub use self::interface::{
    CustodyCallDeps, CustodyCallFn, CustodyCallMember, CustodyCallParams, CustodyCallPayload,
    CustodyCallReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    CustodyConsumerCaseExpectation, CustodyConsumerContractCheck, CustodyConsumerContractDeps,
    CustodyConsumerContractError, CustodyConsumerContractFn, CustodyConsumerContractFuture,
    CustodyConsumerContractParams, CustodyConsumerContractPayload, CustodyConsumerContractReturn,
    CustodyConsumerContractSuccessReturn, CustodyConsumerFailureSummary, CustodyConsumerSampleCase,
    CustodyProducerContractCheck, CustodyProducerContractDeps, CustodyProducerContractError,
    CustodyProducerContractFn, CustodyProducerContractFuture, CustodyProducerContractParams,
    CustodyProducerContractPayload, CustodyProducerContractReturn,
    CustodyProducerContractSuccessReturn, CustodyProducerFailureSummary, CustodyProducerSampleCase,
    DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT, MAX_CUSTODY_CONTRACT_SAMPLE_COUNT,
    MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CustodyCallDepsOverrides, CustodyCallMemberOverrides, CustodyCallParamsOverrides,
    CustodyCallPayloadOverrides, CustodyConsumerContractDepsOverrides,
    CustodyConsumerContractParamsOverrides, CustodyConsumerContractPayloadOverrides,
    CustodyConsumerContractSuccessReturnOverrides, CustodyConsumerFailureSummaryOverrides,
    CustodyConsumerSampleCaseOverrides, CustodyProducerContractDepsOverrides,
    CustodyProducerContractParamsOverrides, CustodyProducerContractPayloadOverrides,
    CustodyProducerContractSuccessReturnOverrides, CustodyProducerFailureSummaryOverrides,
    CustodyProducerSampleCaseOverrides, build_custody_call_deps, build_custody_call_member,
    build_custody_call_params, build_custody_call_payload, build_custody_consumer_contract_deps,
    build_custody_consumer_contract_params, build_custody_consumer_contract_payload,
    build_custody_consumer_contract_success_return, build_custody_consumer_failure_summary,
    build_custody_consumer_sample_case, build_custody_producer_contract_deps,
    build_custody_producer_contract_params, build_custody_producer_contract_payload,
    build_custody_producer_contract_success_return, build_custody_producer_failure_summary,
    build_custody_producer_sample_case, mock_call_custody, mock_run_custody_consumer_contract,
    mock_run_custody_producer_contract,
};

/// Single `custody-port` family call entrypoint enforcing member selection, execution idempotency-key scope parity, pre-decode receipt acceptance, and post-invoke output form verification across `Fresh` and `ResumeByKey` envelopes (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02@v2, CR-07@v2, BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER
/// // Contract: call_custody refuses an unselected CustodyIdentifier ahead of any port call and returns all unconsumed secret wrappers by move.
/// // Arrange: an empty CustodyCallDeps map and a Fresh ProvisionRootAuthority payload carrying a HolderSeed SecretWrapper.
/// // Act: invoke call_custody and poll the returned sendable future to completion.
/// // Assert: returns Err(CustodyError) with ValueRefusal, UnselectedIdentifier(Keyring), and the moved HolderSeed SecretWrapper intact.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use custody_port::call::{CustodyCallDeps, CustodyCallParams, CustodyCallPayload, call_custody};
/// use custody_port::declaration::{
///     CustodyBlobVersion, CustodyIdentifier, CustodyKdfProfile, CustodyStagePlanParams,
///     CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode,
///     RoleAndFinalityScopedOperationPlan, RootOnlyCompensableOperation, WrappingKeyProtectionKind,
/// };
/// use custody_port::error::{CustodyDisposition, CustodyRefusalDetail};
/// use custody_port::port::{
///     CustodyFamilyInput, CustodyInvocationEnvelope, ProvisionRootAuthorityRequest,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
/// };
///
/// // Arrange
/// let deps = CustodyCallDeps {
///     members: BTreeMap::new(),
/// };
/// let params = CustodyCallParams {
///     identifier: CustodyIdentifier::Keyring,
///     plan_params: CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
///         operation_plan: RoleAndFinalityScopedOperationPlan::RootCompensable {
///             operation: RootOnlyCompensableOperation::ProvisionRootAuthority,
///             execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         },
///         expected_blob_version: CustodyBlobVersion::V1,
///         wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
///         kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
///         user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
///         admits_crash_repetition: false,
///     }),
/// };
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let holder_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::HolderSeed {
///         declared_byte_length: 32,
///     },
///     secret_bytes: vec![0x33_u8; 32],
/// })?;
/// let payload = CustodyCallPayload {
///     idempotency_key,
///     envelope: CustodyInvocationEnvelope::Fresh(Box::new(
///         CustodyFamilyInput::ProvisionRootAuthority(Box::new(ProvisionRootAuthorityRequest {
///             holder_seed,
///             identity_signing_secret: None,
///             pq_anchor_secret: None,
///             publisher_derivation_seed: None,
///             principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///             signing_scheme: SignatureSchemeId::MlDsa87,
///             handshake_commitment_form:
///                 HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///             pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         })),
///     )),
/// };
///
/// // Act
/// let mut fut = call_custody(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match Pin::as_mut(&mut fut).poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => return Err("ready call_custody future unexpectedly pending".into()),
/// };
///
/// // Assert
/// let err = match outcome {
///     Ok(_) => return Err("expected UnselectedIdentifier refusal".into()),
///     Err(err) => err,
/// };
/// assert_eq!(err.disposition(), CustodyDisposition::ValueRefusal);
/// assert_eq!(err.member_identifier(), Some(CustodyIdentifier::Keyring));
/// assert_eq!(
///     err.operation_kind(),
///     Some(custody_port::declaration::CustodyOperationKind::ProvisionRootAuthority)
/// );
/// assert_eq!(
///     err.refusal_detail(),
///     Some(&CustodyRefusalDetail::UnselectedIdentifier {
///         identifier: CustodyIdentifier::Keyring,
///     })
/// );
/// let unconsumed = err.into_unconsumed_inputs();
/// assert_eq!(unconsumed.secrets().len(), 1);
/// assert_eq!(unconsumed.secrets()[0].expose_secret_bytes(), &[0x33_u8; 32]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_custody<'a>(
    deps: &'a CustodyCallDeps,
    params: CustodyCallParams,
    payload: CustodyCallPayload,
) -> CustodyCallFuture<'a> {
    self::dispatch::call_custody_impl(deps, params, payload)
}

/// Reusable four-slot producer-contract runner verifying emitted output forms, blob header wire round-trips, protocol-product receipt decoding, and custody-protected material class (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02@v2, IW-04@v2, IW-05@v2, BRANCH-PRODUCER-CONTRACT-REFUSE-INVALID-BOUNDS-OR-MEMBER
/// // Contract: run_custody_producer_contract fails closed with SampleCountOutOfBounds when sample_count == 0.
/// // Arrange: empty CustodyProducerContractDeps and params carrying sample_count == 0.
/// // Act: invoke run_custody_producer_contract and poll the returned future.
/// // Assert: returns Err(CustodyProducerContractError::SampleCountOutOfBounds { actual_count: 0, min_count: 1, max_count: 64 }).
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
/// use custody_port::call::{
///     CustodyProducerContractDepsOverrides, CustodyProducerContractError,
///     CustodyProducerContractParamsOverrides, CustodyProducerContractPayloadOverrides,
///     MAX_CUSTODY_CONTRACT_SAMPLE_COUNT, MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
///     build_custody_producer_contract_deps, build_custody_producer_contract_params,
///     build_custody_producer_contract_payload, run_custody_producer_contract,
/// };
///
/// // Arrange
/// let deps = build_custody_producer_contract_deps(CustodyProducerContractDepsOverrides::default());
/// let params = build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
///     sample_count: Some(0),
///     ..Default::default()
/// });
/// let payload =
///     build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides::default());
///
/// // Act
/// let mut fut = run_custody_producer_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(outcome) = Pin::as_mut(&mut fut).poll(&mut cx) else {
///     return Err("ready producer contract future unexpectedly pending".into());
/// };
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(CustodyProducerContractError::SampleCountOutOfBounds {
///         actual_count: 0,
///         min_count: MIN_CUSTODY_CONTRACT_SAMPLE_COUNT,
///         max_count: MAX_CUSTODY_CONTRACT_SAMPLE_COUNT,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[cfg(any(test, feature = "test-support"))]
pub fn run_custody_producer_contract<'a>(
    deps: &'a CustodyProducerContractDeps,
    params: CustodyProducerContractParams,
    payload: CustodyProducerContractPayload,
) -> CustodyProducerContractFuture<'a> {
    self::contract_producer::run_custody_producer_contract_impl(deps, params, payload)
}

/// Reusable four-slot consumer-contract runner verifying accepted valid forms, unaccepted descriptors, boundary thresholds, malformed encodings, and unconsumed wrapper recovery (`IW-02`, `IW-04`, `IW-05`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02@v2, IW-04@v2, IW-05@v2, BRANCH-CONSUMER-CONTRACT-REFUSE-INVALID-BOUNDS-OR-MEMBER
/// // Contract: run_custody_consumer_contract fails closed with UnregisteredMember when identifier is absent from call_deps.
/// // Arrange: empty CustodyConsumerContractDeps and valid sample_count == 1 for Keyring.
/// // Act: invoke run_custody_consumer_contract and poll the returned future.
/// // Assert: returns Err(CustodyConsumerContractError::UnregisteredMember { identifier: CustodyIdentifier::Keyring }).
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
/// use custody_port::call::{
///     CustodyConsumerContractDepsOverrides, CustodyConsumerContractError,
///     CustodyConsumerContractParamsOverrides, CustodyConsumerContractPayloadOverrides,
///     build_custody_consumer_contract_deps, build_custody_consumer_contract_params,
///     build_custody_consumer_contract_payload, run_custody_consumer_contract,
/// };
/// use custody_port::declaration::CustodyIdentifier;
///
/// // Arrange
/// let deps = build_custody_consumer_contract_deps(CustodyConsumerContractDepsOverrides::default());
/// let params = build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
///     sample_count: Some(1),
///     ..Default::default()
/// });
/// let payload =
///     build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides::default());
///
/// // Act
/// let mut fut = run_custody_consumer_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(outcome) = Pin::as_mut(&mut fut).poll(&mut cx) else {
///     return Err("ready consumer contract future unexpectedly pending".into());
/// };
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(CustodyConsumerContractError::UnregisteredMember {
///         identifier: CustodyIdentifier::Keyring,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[cfg(any(test, feature = "test-support"))]
pub fn run_custody_consumer_contract<'a>(
    deps: &'a CustodyConsumerContractDeps,
    params: CustodyConsumerContractParams,
    payload: CustodyConsumerContractPayload,
) -> CustodyConsumerContractFuture<'a> {
    self::contract_consumer::run_custody_consumer_contract_impl(deps, params, payload)
}
