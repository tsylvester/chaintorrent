//! Single `ingest-port` family call entrypoint alongside `test-support` producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::key_commitment`].
//!
//! This family-entry folder sits at the top of the production `ingest-port` module hierarchy (`declaration` -> `error` -> `port` -> `call`, with `acceptance` -> `call`) and owns the sole family call entrypoint (`call_ingest`) consumed by `plan-orchestrator`, `concrete-first-finder-stage`, `concrete-resolution-stage`, `concrete-publish-stage`, and sibling `port_substitute`, with zero concrete, adapter, vendor, or `package-host-port` dependencies.
//! Behind `#[cfg(any(test, feature = "test-support"))]`, it also owns the reusable four-slot producer-contract (`run_ingest_producer_contract`) and consumer-contract (`run_ingest_consumer_contract`) test runners executed against both `port_substitute` and `adapter-ingest-npm` over bounded upstream tarball fetch (`FF-01`), `ECDSA P-256` / `P-384` release-attestation verification (`FF-01`, `PC-02`, `LC08`, `S30`), and zero-maintainer-commitment First Finder escrow provenance binding (`PC-02`).
//! Rationale: pairing `IngestMemberDeclaration` with `Arc<dyn IIngestPort>` inside `IngestRegisteredMember` lets composition roots construct each admitted adapter once post-fold and share its `Send + Sync` handle across stage callers while keeping `IIngestPort` a single-method `dyn`-compatible trait and giving `call_ingest` the member's declaration for pre-decode `admit_ingest_composition` receipt gating and post-invoke `decode_receipt` output verification.
//! Rationale: `call_ingest` instruments dispatch and completion through the workspace `tracing` facade inside synchronous scopes around `.await` without holding a non-`Send` entered span guard across suspension points, keeping `IngestCallFuture` `Send` while recording correlation key, stage/operation identifier, member identifier, elapsed duration, failure disposition, and setting-named bound/retry refusal events with zero raw secret bytes.
//! Rationale: `SHA-512` lockfile integrity digests (`FF-01`) and `ECDSA P-256` / `P-384` `name@version:integrity` signatures (`LC08`, `S30`) resist random preimage synthesis, so `IngestContractSeedCorpus` supplies valid fixture views that `run_ingest_producer_contract` and `run_ingest_consumer_contract` re-encode across every accepted form variant and declared bound while `arb_malformed_*` generators from [`crate::declaration`] prove `ValueRefusal` on corrupt canonical encodings.
//!
//! Requirements:
//! - `FF-01`
//! - `PC-02`
//! - `LC08`
//! - `S30`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Production member registration, call dependencies, parameters, payload, direct return aliases, and primary family entrypoint (`FF-01`, `PC-02`, `LC08`, `S30`):
//!   - `IngestRegisteredMember { pub declaration: IngestMemberDeclaration, pub port: Arc<dyn IIngestPort> }` (`Clone`, `Send + Sync + 'static`, manual secret-free `std::fmt::Debug` rendering `self.declaration.identifier().name()` and `&self.declaration` without requiring `IIngestPort: Debug`) over `IngestMemberDeclaration` from [`crate::declaration`] and `IIngestPort` from [`crate::port`].
//!   - `IngestCallDeps { pub members: BTreeMap<IngestIdentifier, IngestRegisteredMember> }` (`Clone`, `Send + Sync + 'static`, manual secret-free `std::fmt::Debug` formatting registered `IngestIdentifier` entries in deterministic ascending `BTreeMap` order) keyed by `IngestIdentifier` from [`crate::declaration`].
//!   - `IngestCallParams { pub identifier: IngestIdentifier, pub plan_params: IngestStagePlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, derived total `Ord` with zero hand-written `Ord`) over `IngestIdentifier` and `IngestStagePlanParams` from [`crate::declaration`], projecting `IngestPortParams { plan_params: self.plan_params }` from [`crate::port`] (carrying `DeploymentIdFormDescriptor` and `ParameterSetDigestFormDescriptor` from [`protocol_products::deployment_identity`], `CommitmentSchemeId` from [`protocol_products::merkle_commitment`], and `TlsProfileDescriptorFormDescriptor` from [`protocol_products::key_commitment`]).
//!   - `IngestCallPayload { pub stage_idempotency_key: StageIdempotencyKey, pub envelope: IngestInvocationEnvelope }` (`Clone`, `Debug`, `PartialEq`, `Eq`) over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] and read-only `IngestInvocationEnvelope` (`Fresh(IngestInput)`) from [`crate::port`].
//!   - Direct return and function-pointer aliases in `interface.rs` (returning `IngestOutput` or `IngestError` directly with zero per-function return wrapper structs): `pub type IngestCallReturn = IngestPortReturn;` (`Result<IngestOutput, IngestError>` over `IngestPortReturn` and `IngestOutput` from [`crate::port`] and `IngestError` from [`crate::error`]) and `pub type CallIngestFn = for<'a> fn(&'a IngestCallDeps, IngestCallParams, IngestCallPayload) -> IngestCallFuture<'a>;` over `IngestCallFuture` from [`crate::port`].
//!   - Primary family call function `pub fn call_ingest<'a>(deps: &'a IngestCallDeps, params: IngestCallParams, payload: IngestCallPayload) -> IngestCallFuture<'a>`:
//!     - Resolves `deps.members.get(&params.identifier)` (`RecoverableIngestRefusalDetail::UnselectedIdentifier` when absent), then runs pre-decode composition and receipt validation via `admit_ingest_composition` from [`crate::acceptance`] (over `IngestAcceptanceInputForms::ActiveSlot`, `PlaintextRootDisclosureMode::Public` from [`protocol_products::merkle_commitment`], `SingleUseFormDescriptor` slot checks over [`boundary_wrappers::single_use_wrapper`], `SecretFormDescriptor` slot checks over [`boundary_wrappers::secret_wrapper`], `Some(payload.stage_idempotency_key)` narrowed via [`boundary_wrappers::idempotency_primitives`], and `SignatureSchemeId` policy checks over [`protocol_products::key_commitment`]) alongside `IngestPortPayload::validate_invocation` from [`crate::port`].
//!     - Invokes `registered.port.invoke(IngestPortParams { plan_params: params.plan_params }, IngestPortPayload { stage_idempotency_key: payload.stage_idempotency_key, envelope: payload.envelope })`, surfaces any member `Err(IngestError)` unchanged (preserving uniquely owned opaque `MemberSource` downcasting and unconsumed `SingleUseWrapper` move recovery), validates `Ok(output)` via `IngestOutput::verify_for_port_params` and the carried product wrapper's `decode_receipt` (`UpstreamTarballProduct::decode_receipt`, `ReleaseAttestationProduct::decode_receipt`, or `EscrowProvenanceProduct::decode_receipt` from [`crate::declaration`]) against the computed output form, and emits secret-free `tracing` spans and structured duration, outcome, and setting-named bound/retry events.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (with zero enum builders and zero stateless `IIngestPort` stub, leaving the stateful port substitute and port-contract runner exclusively to `port_substitute`):
//!   - Closed contract-check identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, derived total `Ord` matching `ALL`, exposing `ALL` and total lowercase snake-case `const fn name(self) -> &'static str`):
//!     - `IngestProducerContractCheck` (`ALL: [Self; 4]`): `PreRunCompositionAdmission` (`"pre_run_composition_admission"`), `MemberInvocationSuccess` (`"member_invocation_success"`), `EmittedFormAlignment` (`"emitted_form_alignment"`), and `OutputReceiptConformance` (`"output_receipt_conformance"`).
//!     - `IngestConsumerContractCheck` (`ALL: [Self; 5]`): `RegressionFixtureReplay` (`"regression_fixture_replay"`), `AcceptedFormsAndDeclaredBounds` (`"accepted_forms_and_declared_bounds"`), `UnacceptedDescriptorVariant` (`"unaccepted_descriptor_variant"`), `OutsideDeclaredBound` (`"outside_declared_bound"`), and `MalformedEncodingValueDisposition` (`"malformed_encoding_value_disposition"`).
//!   - Shared contract seed corpus and persisted consumer regression fixture:
//!     - `IngestContractSeedCorpus { pub tarball_requests: Vec<TarballFetchRequestView>, pub attestation_queries: BTreeMap<IngestAttestationSchemePolicy, Vec<AttestationVerificationQueryView>>, pub escrow_inputs: BTreeMap<IngestAttestationSchemePolicy, Vec<EscrowProvenanceInputView>>, pub stage_execution_key: StageIdempotencyKey, pub inner_call_key: StageIdempotencyKey }` (`Clone`, `Debug`, `PartialEq`, `Eq`) over validated views from [`crate::declaration`] and `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`].
//!     - `IngestConsumerRegressionCase { pub operation_kind: IngestOperationKind, pub scheme_policy: IngestAttestationSchemePolicy, pub malformed_input: IngestInput, pub stage_idempotency_key: StageIdempotencyKey }` (`Clone`, `Debug`, `PartialEq`, `Eq`) replayed before new seeded `proptest` malformed samples.
//!   - Reusable four-slot producer-contract runner (`pub fn run_ingest_producer_contract<'a>(deps: &'a IngestProducerContractDeps, params: IngestProducerContractParams, payload: IngestProducerContractPayload) -> IngestProducerContractFuture<'a>`):
//!     - `IngestProducerContractDeps { pub member: Arc<dyn IIngestPort> }` (`Clone`, `Send + Sync + 'static`, manual secret-free `std::fmt::Debug`), `IngestProducerContractParams { pub declaration: IngestMemberDeclaration, pub cases_per_form: u32, pub proptest_seed: [u8; 32] }` (`Clone`, `Debug`, `PartialEq`, `Eq`), `IngestProducerContractPayload { pub corpus: IngestContractSeedCorpus }` (`Clone`, `Debug`, `PartialEq`, `Eq`), and `IngestProducerContractSuccess { pub cases_verified: usize, pub verified_checks: BTreeSet<IngestProducerContractCheck> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!     - Uniquely owned thread-safe `IngestProducerContractError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero raw secret bytes):
//!       - Corpus and composition variants: `EmptyCorpusCoverage { missing_operation: IngestOperationKind, missing_policy: IngestAttestationSchemePolicy }`, `DeclarationComposition(IngestCompositionRefusal)`, and `CorpusEncoding(IngestDeclarationError)`.
//!       - Invocation and output-conformance variants: `MemberReturnedFailure { check: IngestProducerContractCheck, operation_kind: IngestOperationKind, error: Box<IngestError> }`, `EmittedFormMismatch { expected_form: IngestOutputFormDescriptor, actual_form: IngestOutputFormDescriptor, validation_error: IngestPortValidationError }`, `OutputDecodeFailed { expected_form: IngestOutputFormDescriptor, error: IngestDeclarationError }`, and `OutputRelationViolated { operation_kind: IngestOperationKind, expected_output_slot: IngestOutputSlot }`.
//!     - Direct return and function-pointer aliases: `IngestProducerContractReturn = Result<IngestProducerContractSuccess, IngestProducerContractError>`, `IngestProducerContractFuture<'a> = Pin<Box<dyn Future<Output = IngestProducerContractReturn> + Send + 'a>>`, and `RunIngestProducerContractFn = for<'a> fn(&'a IngestProducerContractDeps, IngestProducerContractParams, IngestProducerContractPayload) -> IngestProducerContractFuture<'a>`.
//!   - Reusable four-slot consumer-contract runner (`pub fn run_ingest_consumer_contract<'a>(deps: &'a IngestConsumerContractDeps, params: IngestConsumerContractParams, payload: IngestConsumerContractPayload) -> IngestConsumerContractFuture<'a>`):
//!     - `IngestConsumerContractDeps { pub member: Arc<dyn IIngestPort> }` (`Clone`, `Send + Sync + 'static`, manual secret-free `std::fmt::Debug`), `IngestConsumerContractParams { pub declaration: IngestMemberDeclaration, pub malformed_cases_per_form: u32, pub proptest_seed: [u8; 32] }` (`Clone`, `Debug`, `PartialEq`, `Eq`), `IngestConsumerContractPayload { pub corpus: IngestContractSeedCorpus, pub persisted_regressions: Vec<IngestConsumerRegressionCase> }` (`Clone`, `Debug`, `PartialEq`, `Eq`), and `IngestConsumerContractSuccess { pub accepted_cases_verified: usize, pub refusal_cases_verified: usize, pub verified_checks: BTreeSet<IngestConsumerContractCheck> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!     - Uniquely owned thread-safe `IngestConsumerContractError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero raw secret bytes):
//!       - Corpus and accepted-form variants: `EmptyCorpusCoverage { missing_operation: IngestOperationKind, missing_policy: IngestAttestationSchemePolicy }`, `CorpusEncoding(IngestDeclarationError)`, and `AcceptedCaseRejected { check: IngestConsumerContractCheck, operation_kind: IngestOperationKind, error: Box<IngestError> }`.
//!       - Descriptor, scope, bound, and malformed-encoding variants: `UnacceptedDescriptorAdmitted { operation_kind: IngestOperationKind, presented_form: IngestInputFormDescriptor }`, `DisallowedScopeAdmitted { scope_kind: IdempotencyScopeKind }`, `OutOfBoundsPlanAdmitted { operation_kind: IngestOperationKind }`, `MalformedInputAdmitted { check: IngestConsumerContractCheck, operation_kind: IngestOperationKind, accepted_form: IngestInputFormDescriptor }`, and `WrongMalformedDisposition { check: IngestConsumerContractCheck, operation_kind: IngestOperationKind, actual_disposition: IngestDisposition, error: Box<IngestError> }`.
//!     - Direct return and function-pointer aliases: `IngestConsumerContractReturn = Result<IngestConsumerContractSuccess, IngestConsumerContractError>`, `IngestConsumerContractFuture<'a> = Pin<Box<dyn Future<Output = IngestConsumerContractReturn> + Send + 'a>>`, and `RunIngestConsumerContractFn = for<'a> fn(&'a IngestConsumerContractDeps, IngestConsumerContractParams, IngestConsumerContractPayload) -> IngestConsumerContractFuture<'a>`.
//!   - Builders and standalone function mocks:
//!     - Handed-port builders taking port collaborators ahead of `#[derive(Default)]` overrides: `IngestRegisteredMemberOverrides` + `build_ingest_registered_member` (taking `port: Arc<dyn IIngestPort>`), `IngestCallDepsOverrides` + `build_ingest_call_deps` (taking `members: BTreeMap<IngestIdentifier, IngestRegisteredMember>`), `IngestProducerContractDepsOverrides` + `build_ingest_producer_contract_deps` (taking `member: Arc<dyn IIngestPort>`), and `IngestConsumerContractDepsOverrides` + `build_ingest_consumer_contract_deps` (taking `member: Arc<dyn IIngestPort>`).
//!     - Owned-record builders: `IngestCallParamsOverrides` + `build_ingest_call_params`, `IngestCallPayloadOverrides` + `build_ingest_call_payload`, `IngestContractSeedCorpusOverrides` + `build_ingest_contract_seed_corpus`, `IngestConsumerRegressionCaseOverrides` + `build_ingest_consumer_regression_case`, `IngestProducerContractParamsOverrides` + `build_ingest_producer_contract_params`, `IngestProducerContractPayloadOverrides` + `build_ingest_producer_contract_payload`, `IngestProducerContractSuccessOverrides` + `build_ingest_producer_contract_success`, `IngestConsumerContractParamsOverrides` + `build_ingest_consumer_contract_params`, `IngestConsumerContractPayloadOverrides` + `build_ingest_consumer_contract_payload`, and `IngestConsumerContractSuccessOverrides` + `build_ingest_consumer_contract_success`.
//!     - Standalone function mocks implementing their `Fn` aliases with zero extra parameters: `mock_call_ingest` (returning `Ok(IngestOutput)` aligned with `params.plan_params`), `mock_run_ingest_producer_contract`, and `mock_run_ingest_consumer_contract`.
//!
//! Branches (canonical closed-set and record ordering across `IngestCallParams`, `IngestProducerContractCheck`, `IngestConsumerContractCheck`, `IngestProducerContractSuccess`, and `IngestConsumerContractSuccess`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `IngestProducerContractCheck::ALL` and `IngestConsumerContractCheck::ALL` are compared across adjacent pairs and inserted into `BTreeSet`, and distinct field variations of `IngestCallParams`, `IngestProducerContractSuccess`, and `IngestConsumerContractSuccess` are compared via `PartialOrd` / `Ord` and collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every unit closed-set variant in strictly ascending `ALL` declaration order and orders record instances lexicographically by their fields in declared order with zero hand-written `Ord` implementation.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and record ordering is total and deterministic across runs.
//!
//! Branches (`IngestProducerContractCheck::name`, `IngestConsumerContractCheck::name`, and secret-free `std::fmt::Debug` on `IngestRegisteredMember`, `IngestCallDeps`, `IngestProducerContractDeps`, and `IngestConsumerContractDeps`):
//! - `BRANCH-CHECK-IDENTIFIER-SPELLING-AND-DEPS-DEBUG`:
//!   Condition: any closed variant of `IngestProducerContractCheck` or `IngestConsumerContractCheck` is queried via `name(self)`, or `IngestRegisteredMember`, `IngestCallDeps`, `IngestProducerContractDeps`, or `IngestConsumerContractDeps` is formatted via `std::fmt::Debug`.
//!   Decision: exhaustive `match` maps each check variant to its distinct canonical lowercase snake-case `&'static str` spelling, and manual `Debug` implementations render registered `IngestIdentifier::name` spellings and `IngestMemberDeclaration` metadata without requiring `IIngestPort: Debug` or reading raw secret bytes.
//!   Dependency: `IngestIdentifier::name` and `IngestMemberDeclaration::fmt` from [`crate::declaration`].
//!   Outcome: returns each variant's distinct static `&'static str` spelling or writes secret-free `std::fmt::Debug` output returning `std::fmt::Result`.
//!
//! Branches (`call_ingest`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER`:
//!   Condition: `deps.members.get(&params.identifier)` returns `None`.
//!   Decision: refuses dispatch ahead of any process-boundary port call because `params.identifier` is absent from `deps.members`, emitting a structured `tracing` error event inside the family-call span carrying `(run_key, stage_id, member_id, duration, PreEffectFailure, UnselectedIdentifier)` with zero raw secret bytes.
//!   Dependency: `IngestError::from_recoverable_refusal` from [`crate::error`].
//!   Outcome: returns `Err(IngestError)` with `source_id() == params.identifier`, `operation_kind() == params.plan_params.operation_kind`, `stage_idempotency_key() == Some(&payload.stage_idempotency_key)`, `disposition() == IngestDisposition::PreEffectFailure`, `failed_capability() == IngestFailedCapability::FamilyDispatch`, `recovery_action() == IngestRecoveryAction::CorrectAdmittedPlanSelection`, and `refusal_detail() == Some(&IngestRefusalDetail::UnselectedIdentifier { identifier: params.identifier })`.
//! - `BRANCH-CALL-DISALLOWED-IDEMPOTENCY-SCOPE`:
//!   Condition: `deps.members.get(&params.identifier)` returns `Some(registered)`, and `admit_ingest_composition` (with `execution_key: Some(payload.stage_idempotency_key)`) or `IngestPortPayload::admit_execution_scope(&registered.declaration)` refuses `payload.stage_idempotency_key` because its `IdempotencyScopeKind` is `SagaRun`, `SagaCompensation`, or `SagaFinalizer`.
//!   Decision: rejects run-level, compensation, and finalizer idempotency scopes on `ReadOnlyNonIrreversible` `ingest-port` ahead of payload decoding or `IIngestPort::invoke`, recording a structured `PreEffectFailure` event in the `tracing` call span (`FF-01`, `PC-02`).
//!   Dependency: `admit_ingest_composition` from [`crate::acceptance`], `StageIdempotencyKey::into_narrowing` from [`boundary_wrappers::idempotency_primitives`], and `IngestError::from_recoverable_refusal` from [`crate::error`].
//!   Outcome: returns `Err(IngestError)` with `disposition() == IngestDisposition::PreEffectFailure`, `failed_capability() == IngestFailedCapability::FamilyDispatch`, `recovery_action() == IngestRecoveryAction::CorrectAdmittedPlanSelection`, and `refusal_detail() == Some(&IngestRefusalDetail::DisallowedIdempotencyScope { scope_kind })`.
//! - `BRANCH-CALL-PLAN-OR-DECLARATION-POLICY-REFUSAL`:
//!   Condition: `deps.members.get(&params.identifier)` returns `Some(registered)` with an admitted execution key (`StageExecution` or `InnerFamilyCall`), and either `registered.declaration.identifier() != params.identifier` or `admit_ingest_composition` refuses `(registered.declaration, params.plan_params)` on `UnsupportedAttestationSchemePolicy`, `DisallowedAttestationSignatureScheme`, `TarballCeilingOutsideDeclaration`, `DeadlineOutsideDeclaration`, `RetryBudgetOutsideDeclaration`, `InvalidUpstreamTlsProfileForm` (non-`WebPkiBrowserEndpoint`), `NonCtMerkle512PlaintextScheme` (non-`CtMerkle512_4kV1`), `NonPublicPlaintextDisclosureMode`, `MemberAndNamespaceAlignment`, `MissingRequiredCrossSlotRelation`, `MissingRequiredInnerSelection`, or `InvalidOutputInheritance`.
//!   Decision: maps `IngestCompositionRefusal` exhaustively with zero wildcard arms onto its matching `RecoverableIngestRefusalDetail` (`DisallowedTlsProfile`, `DisallowedAttestationScheme`, `DeclarationOrProductValidation`, or `ReceiptFormRefusal`), emits a secret-free `tracing` refusal event (naming the governing ceiling or deadline/retry bound where violated), and halts before calling `registered.port.invoke` (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `admit_ingest_composition` from [`crate::acceptance`], `IngestPortParams::validate_protocol_forms` from [`crate::port`], and `IngestError::from_recoverable_refusal` from [`crate::error`].
//!   Outcome: returns `Err(IngestError)` with `disposition() == IngestDisposition::ValueRefusal` carrying the mapped `IngestRefusalDetail`.
//! - `BRANCH-CALL-INPUT-RECEIPT-FORM-REFUSAL`:
//!   Condition: `registered.declaration` and `params.plan_params` satisfy plan-level checks, and `admit_ingest_composition` (over `IngestAcceptanceInputForms::ActiveSlot(received_slot_form)` derived from `payload.envelope.input().form_descriptor()`) or `IngestPortPayload::validate_invocation` refuses the received `IngestInput` wrapper on `OperationSlotMismatch`, `UnexpectedOutputFormOnInputSlot`, `InputSlotTarballCeilingMismatch`, `InputSlotCallBudgetMismatch`, `CrossSlotSchemePolicyMismatch`, `CrossSlotDescriptorFieldMismatch`, `SingleUseCustodyForbidden`, or `SecretMaterialForbidden`.
//!   Decision: refuses mismatched operation slots, output-arm products on input slots, or disagreed form-descriptor parameters ahead of private canonical byte decoding and `IIngestPort::invoke`, recording a structured `ValueRefusal` event in the `tracing` call span (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `admit_ingest_composition` from [`crate::acceptance`], `IngestPortPayload::validate_invocation` from [`crate::port`], and `IngestError::from_recoverable_refusal` from [`crate::error`].
//!   Outcome: returns `Err(IngestError)` with `disposition() == IngestDisposition::ValueRefusal` carrying `IngestRefusalDetail::ReceiptFormRefusal { slot: IngestBoundarySlot::Input(payload.envelope.input().input_slot()) }` (or `IngestRefusalDetail::DeclarationOrProductValidation` when single-use custody is forbidden).
//! - `BRANCH-CALL-MEMBER-ERROR-PROPAGATED-INTACT`:
//!   Condition: pre-dispatch acceptance and `IngestPortPayload::validate_invocation` admit the invocation, and `registered.port.invoke(IngestPortParams { plan_params: params.plan_params }, IngestPortPayload { stage_idempotency_key: payload.stage_idempotency_key, envelope: payload.envelope }).await` returns `Err(member_error)`.
//!   Decision: surfaces `member_error` unchanged with zero wrapping, zero conversion, and zero secret exposure, preserving its `IngestDisposition`, `IngestFailedCapability`, `IngestRecoveryAction`, uniquely owned opaque `MemberSource` (`downcast_member_source::<E>()`), or `IngestRefusalDetail`, and any unconsumed `SingleUseWrapper` inputs by move, while emitting a secret-free `tracing` outcome event (and setting-named event when `member_error.refusal_detail()` reports `TransientUpstreamExhausted` or `TarballByteBoundViolation`) (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `IIngestPort::invoke` from [`crate::port`], `IngestError::disposition` and `IngestError::refusal_detail` from [`crate::error`], and `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(member_error)` unchanged.
//! - `BRANCH-CALL-OUTPUT-CONFORMANCE-REFUSAL`:
//!   Condition: `registered.port.invoke(port_params, port_payload).await` returns `Ok(output)`, and either `output.verify_for_port_params(port_params)` fails (because `output.form_descriptor()` disagrees with `port_params.expected_output_form()` computed from `accepted_composition.output_forms`) or the carried product wrapper fails `UpstreamTarballProduct::decode_receipt`, `ReleaseAttestationProduct::decode_receipt`, or `EscrowProvenanceProduct::decode_receipt` under that computed output form descriptor.
//!   Decision: fails closed at the family exit boundary so wrong-form or corrupt `IngestOutput` encodings never reach `cas-port` or downstream stages, converting `IngestPortValidationError` via `into_ingest_error` (`ReceiptFormRefusal { slot: IngestBoundarySlot::Output(output.output_slot()) }`) or wrapping `IngestDeclarationError` in `RecoverableIngestRefusalDetail::DeclarationOrProductValidation { error }` (`ValueRefusal`) and recording the refusal in the `tracing` call span (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `IIngestPort::invoke`, `IngestOutput::verify_for_port_params`, and `IngestPortValidationError::into_ingest_error` from [`crate::port`]; `UpstreamTarballProduct::decode_receipt`, `ReleaseAttestationProduct::decode_receipt`, and `EscrowProvenanceProduct::decode_receipt` from [`crate::declaration`]; and `IngestError::from_recoverable_refusal` from [`crate::error`].
//!   Outcome: returns `Err(IngestError)` with `disposition() == IngestDisposition::ValueRefusal` carrying `IngestRefusalDetail::ReceiptFormRefusal { slot: IngestBoundarySlot::Output(output.output_slot()) }` or `IngestRefusalDetail::DeclarationOrProductValidation { error }`.
//! - `BRANCH-CALL-DISPATCH-AND-OUTPUT-VERIFIED-SUCCESS`:
//!   Condition: `deps.members.get(&params.identifier)` finds `registered`, `admit_ingest_composition` and `IngestPortPayload::validate_invocation` admit `(registered.declaration, params.plan_params, payload)`, `registered.port.invoke(port_params, port_payload).await` returns `Ok(output)`, `output.verify_for_port_params(port_params)` confirms `output.form_descriptor() == port_params.expected_output_form()`, and the carried product wrapper passes `decode_receipt` under that computed output form across `FetchUpstreamTarball`, `VerifyReleaseAttestation`, or `BindEscrowProvenance`.
//!   Decision: emits a structured `tracing` completion event inside the call span carrying `(run_key, stage_id, member_id, duration, output_slot, output_form)` with zero raw secret bytes and delivers `output` directly (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `admit_ingest_composition` from [`crate::acceptance`], `IIngestPort::invoke` and `IngestOutput::verify_for_port_params` from [`crate::port`], and `UpstreamTarballProduct::decode_receipt`, `ReleaseAttestationProduct::decode_receipt`, and `EscrowProvenanceProduct::decode_receipt` from [`crate::declaration`].
//!   Outcome: returns `Ok(output)` directly.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_ingest_producer_contract`, `run_ingest_consumer_contract`, and contract error `std::fmt::Display` / `std::error::Error::source`):
//! - `BRANCH-PRODUCER-CONTRACT-CORPUS-OR-MEMBER-VIOLATION`:
//!   Condition: `run_ingest_producer_contract` receives a `params.declaration` failing `admit_ingest_composition`, an `IngestContractSeedCorpus` omitting any `(IngestOperationKind::ALL, params.declaration.admitted_scheme_policies())` pair or failing product encoding, or a `deps.member` (`Arc<dyn IIngestPort>`) that returns `Err(IngestError)`, emits an `IngestOutput` whose `form_descriptor()` disagrees with `port_params.expected_output_form()`, emits an encoding failing `decode_receipt`, or violates input-to-output provenance alignment (`alias_key`, `canonical_tarball_url`, `expected_lockfile_integrity` when `Some`, `(asset_root, tarball_integrity)`, or `(deployment_id, escrow_parameter_set)` and `!superseded_dead_roots.contains(&asset_root)`).
//!   Decision: fails closed on the violated `IngestProducerContractCheck` (`PreRunCompositionAdmission`, `MemberInvocationSuccess`, `EmittedFormAlignment`, or `OutputReceiptConformance`) and surfaces the underlying `IngestCompositionRefusal`, `IngestDeclarationError`, `IngestPortValidationError`, or `Box<IngestError>` intact (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `admit_ingest_composition` from [`crate::acceptance`], `IIngestPort::invoke` and `IngestOutput::verify_for_port_params` from [`crate::port`], and `UpstreamTarballProduct::try_new` / `decode_receipt`, `ReleaseAttestationProduct::try_new` / `decode_receipt`, and `EscrowProvenanceProduct::try_new` / `decode_receipt` from [`crate::declaration`].
//!   Outcome: returns `Err(IngestProducerContractError)`.
//! - `BRANCH-PRODUCER-CONTRACT-ALL-FORMS-AND-BOUNDS-VERIFIED`:
//!   Condition: `params.declaration` passes `admit_ingest_composition`, `payload.corpus` covers all `(IngestOperationKind::ALL, params.declaration.admitted_scheme_policies())` combinations, and across every accepted form variant, declared boundary (`min_tarball_ceiling`, `max_tarball_ceiling`, `min_deadline_millis`, `max_deadline_millis`, `1` and `max_retry_attempts`, `StageExecution` and `InnerFamilyCall` execution keys), and seeded interior sample (`params.cases_per_form`, `params.proptest_seed`), `deps.member.invoke` returns `Ok(output)` passing `verify_for_port_params`, `decode_receipt`, and input-to-output provenance checks.
//!   Decision: counts verified producer cases via `saturating_add` and records all `IngestProducerContractCheck::ALL` variants in `verified_checks` (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `admit_ingest_composition` from [`crate::acceptance`], `IIngestPort::invoke` and `IngestOutput::verify_for_port_params` from [`crate::port`], and `UpstreamTarballProduct`, `ReleaseAttestationProduct`, and `EscrowProvenanceProduct` `try_new` and `decode_receipt` from [`crate::declaration`].
//!   Outcome: returns `Ok(IngestProducerContractSuccess { cases_verified, verified_checks })`.
//! - `BRANCH-CONSUMER-CONTRACT-VIOLATION`:
//!   Condition: `run_ingest_consumer_contract` receives an incomplete `payload.corpus`, or `deps.member` rejects a valid accepted-form / declared-bound sample, admits an unaccepted closed form-descriptor variant (output-arm descriptor on an input slot, cross-wired operation slot, `PinnedMlDsa87Channel`, `Blake3Bao1k`, or unconfigured `IngestAttestationSchemePolicy`), admits a disallowed `StageIdempotencyKey` scope (`SagaRun`, `SagaCompensation`, `SagaFinalizer`), admits a descriptor parameter just outside `params.declaration`'s declared bounds (`checked_sub(1)` below `min_*` or `checked_add(1)` above `max_*` where representable within type bounds), or on a persisted `IngestConsumerRegressionCase` or shrinking malformed sample from `arb_malformed_upstream_tarball_product`, `arb_malformed_release_attestation_product`, or `arb_malformed_escrow_provenance_product` either returns `Ok(_)` or returns `Err(error)` with `error.disposition() != IngestDisposition::ValueRefusal`.
//!   Decision: replays `payload.persisted_regressions` ahead of new seeded `proptest` malformed samples and fails closed with the exact `IngestConsumerContractError` naming the violated `IngestConsumerContractCheck` (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `admit_ingest_composition` from [`crate::acceptance`], `IIngestPort::invoke` from [`crate::port`], and `arb_malformed_upstream_tarball_product`, `arb_malformed_release_attestation_product`, and `arb_malformed_escrow_provenance_product` from [`crate::declaration`].
//!   Outcome: returns `Err(IngestConsumerContractError)`.
//! - `BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-VERIFIED`:
//!   Condition: `payload.persisted_regressions` replay cleanly with `IngestDisposition::ValueRefusal`, every accepted form and declared-bound sample succeeds, every unaccepted closed descriptor variant, disallowed `IdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`], and just-outside-declared-bound descriptor (`checked_sub(1)` / `checked_add(1)` where representable) is refused, and every seeded shrinking malformed-encoding sample under an accepted form descriptor fails closed with `IngestDisposition::ValueRefusal`.
//!   Decision: counts `accepted_cases_verified` and `refusal_cases_verified` via `saturating_add` and records all `IngestConsumerContractCheck::ALL` variants in `verified_checks` (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `admit_ingest_composition` from [`crate::acceptance`], `IIngestPort::invoke` from [`crate::port`], and `arb_malformed_upstream_tarball_product`, `arb_malformed_release_attestation_product`, and `arb_malformed_escrow_provenance_product` from [`crate::declaration`].
//!   Outcome: returns `Ok(IngestConsumerContractSuccess { accepted_cases_verified, refusal_cases_verified, verified_checks })`.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`:
//!   Condition: any variant of `IngestProducerContractError` or `IngestConsumerContractError` is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats canonical `.name()` spellings and secret-free inner error messages with zero raw secret bytes, returning `Some(inner)` on variants wrapping `IngestCompositionRefusal`, `IngestDeclarationError`, `IngestPortValidationError`, or `Box<IngestError>` (`Some(error.as_ref())`) and `None` on local contract-violation variants.
//!   Dependency: `IngestOperationKind::name`, `IngestAttestationSchemePolicy::name`, `IngestOutputSlot::name`, `IngestProducerContractCheck::name`, `IngestConsumerContractCheck::name`, `IdempotencyScopeKind::name`, `IngestDisposition::name`, and inner `Display` / `Error::source` implementations across [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: writes a secret-free diagnostic summary returning `std::fmt::Result` and returns the intact `Option<&(dyn std::error::Error + 'static)>` source.

#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_checks;
#[cfg(any(test, feature = "test-support"))]
mod contract_fmt;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
mod deps;
mod dispatch;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_dispatch;
#[cfg(test)]
mod test_call_refusals;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_harness_outputs;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_telemetry_harness;

#[cfg(any(test, feature = "test-support"))]
pub use contract_consumer::run_ingest_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use contract_producer::run_ingest_producer_contract;
pub use dispatch::call_ingest;

pub use interface::{
    CallIngestFn, IngestCallDeps, IngestCallParams, IngestCallPayload, IngestCallReturn,
    IngestRegisteredMember,
};
#[cfg(any(test, feature = "test-support"))]
pub use interface::{
    IngestConsumerContractCheck, IngestConsumerContractDeps, IngestConsumerContractError,
    IngestConsumerContractFuture, IngestConsumerContractParams, IngestConsumerContractPayload,
    IngestConsumerContractReturn, IngestConsumerContractSuccess, IngestConsumerRegressionCase,
    IngestContractSeedCorpus, IngestProducerContractCheck, IngestProducerContractDeps,
    IngestProducerContractError, IngestProducerContractFuture, IngestProducerContractParams,
    IngestProducerContractPayload, IngestProducerContractReturn, IngestProducerContractSuccess,
    RunIngestConsumerContractFn, RunIngestProducerContractFn,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    IngestCallDepsOverrides, IngestCallParamsOverrides, IngestCallPayloadOverrides,
    IngestConsumerContractDepsOverrides, IngestConsumerContractParamsOverrides,
    IngestConsumerContractPayloadOverrides, IngestConsumerContractSuccessOverrides,
    IngestConsumerRegressionCaseOverrides, IngestContractSeedCorpusOverrides,
    IngestProducerContractDepsOverrides, IngestProducerContractParamsOverrides,
    IngestProducerContractPayloadOverrides, IngestProducerContractSuccessOverrides,
    IngestRegisteredMemberOverrides, build_ingest_call_deps, build_ingest_call_params,
    build_ingest_call_payload, build_ingest_consumer_contract_deps,
    build_ingest_consumer_contract_params, build_ingest_consumer_contract_payload,
    build_ingest_consumer_contract_success, build_ingest_consumer_regression_case,
    build_ingest_contract_seed_corpus, build_ingest_producer_contract_deps,
    build_ingest_producer_contract_params, build_ingest_producer_contract_payload,
    build_ingest_producer_contract_success, build_ingest_registered_member, mock_call_ingest,
    mock_run_ingest_consumer_contract, mock_run_ingest_producer_contract,
};
