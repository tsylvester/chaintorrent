//! Single chain-forms family call entrypoint and `test-support` reusable producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This entry family-port folder owns `chain-forms-port`'s sole family call entrypoint (`call_chain_forms`), routing admitted `ChainFormsIdentifier` selections (`evm` and `pq` from [`crate::declaration`]) across constructed `Arc<dyn IChainFormsPort>` collaborators from [`crate::port`] without exposing concrete implementations, vendor types, or algebraic-capability types to callers.
//! Before any member decodes payload bytes, `call_chain_forms` refuses stateless `ResumeByKey` envelopes bound to `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], checks received product descriptors by shared borrow without consuming single-use inputs, and enforces pre-decode slot-form, word-layout (`256`-bit `EvmWords256` versus `512`-bit `PqWords512` `BS33`), principal-width (`20`-byte `EvmBytes20` versus `64`-byte `ProtocolBytes64` `LC04`), and `CAIP-2` namespace (`eip155` versus `chainpq` `BS32`) acceptance via `accept_chain_forms` from [`crate::acceptance`].
//! On every unselected-identifier, `ResumeByKey`, descriptor-mismatch, or pre-decode acceptance refusal, `call_chain_forms` extracts all unconsumed move-only single-use inputs (`SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] and `SignedIntentProduct` or `ClaimVoucherProduct` from [`protocol_products::intent_and_voucher_forms`]) by move into `ChainFormsError` from [`crate::error`], preserving `X33` single-nonce custody and secret-free form-descriptor-only diagnostics (`CR-07` over [`boundary_wrappers::secret_wrapper`]).
//! Behind `#[cfg(any(test, feature = "test-support"))]`, this folder also exports owned-object builders, `mock_call_chain_forms`, and reusable four-slot producer-contract (`run_chain_forms_producer_contract`) and consumer-contract (`run_chain_forms_consumer_contract`) test runners exercising concrete implementations against multi-sample `arb_*` form builders and shrinking `arb_malformed_*` generators from [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! Requirements:
//! - `CR-09@v3`
//! - `LC-13@v3`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants, zero `Option<T>` fields, and zero production `Default` implementations):
//! - Production four-slot family-call types and primary entrypoint (`interface.rs` and `mod.rs`):
//!   - `ChainFormsCallDeps` (`Clone`, `Send + Sync + 'static`; `{ pub members: BTreeMap<ChainFormsIdentifier, Arc<dyn IChainFormsPort>> }` over `ChainFormsIdentifier` from [`crate::declaration`] and `IChainFormsPort` from [`crate::port`]), keying constructed member handles in a deterministic `BTreeMap` rather than `HashMap` and implementing `std::fmt::Debug` over registered `ChainFormsIdentifier::name` keys so `IChainFormsPort` requires no `Debug` supertrait.
//!   - `ChainFormsCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: ChainFormsIdentifier, pub operation_params: ChainFormsOperationParams }` over `ChainFormsIdentifier` from [`crate::declaration`] and `ChainFormsOperationParams` from [`crate::port`]).
//!   - `ChainFormsCallPayload` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`; `{ pub idempotency_key: StageIdempotencyKey, pub envelope: ChainFormsInvocationEnvelope }` over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] and `ChainFormsInvocationEnvelope` from [`crate::port`]).
//!   - `CallChainFormsFn` (`fn(&ChainFormsCallDeps, ChainFormsCallParams, ChainFormsCallPayload) -> ChainFormsPortReturn`, returning `ChainFormsPortReturn = Result<ChainFormsOutput, ChainFormsError>` from [`crate::port`] directly with zero per-function return wrapper structs) and primary entrypoint `pub fn call_chain_forms(deps: &ChainFormsCallDeps, params: ChainFormsCallParams, payload: ChainFormsCallPayload) -> ChainFormsPortReturn`.
//!   - Synchronous direct workspace `tracing` instrumentation on `call_chain_forms` (`CR-09@v3`, `LC-13@v3`):
//!     - Enters `tracing::info_span!("call_chain_forms", run_key = ?stage_key.correlation_id(), stage_identifier = ?stage_key.stage_identity_digest(), member_identifier = params.identifier.name(), operation = operation.name())` around the synchronous dispatch and captures write-only elapsed microseconds `duration_us: u64` from `std::time::Instant::now()` (never influencing any branch decision, return value, or error payload).
//!     - Emits one structured secret-free exit event inside `"call_chain_forms"` before the span exits: `tracing::info!` `"chain_forms_call_succeeded"` (`duration_us`, `output_form`), `tracing::warn!` `"chain_forms_call_refused"` (`duration_us`, `disposition`, secret-free `refusal_detail = %detail`), or `tracing::warn!` `"chain_forms_call_member_failed"` (`duration_us`, `disposition`, `refusal_detail = "member_source"`).
//!     - Verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`), with zero local `tracing::Subscriber` implementations and zero `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache` calls.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` for `call_chain_forms`:
//!   - Handed collaborator builder `ChainFormsCallDepsOverrides` (`#[derive(Default)] pub struct ChainFormsCallDepsOverrides {}`) and `build_chain_forms_call_deps(members: BTreeMap<ChainFormsIdentifier, Arc<dyn IChainFormsPort>>, _overrides: ChainFormsCallDepsOverrides) -> ChainFormsCallDeps`, taking injected `members` ahead of `_overrides` with zero exported `port_substitute` on this pure in-process product-transform family.
//!   - `#[derive(Default)]` `Option`-override builders `ChainFormsCallParamsOverrides` / `build_chain_forms_call_params` and `ChainFormsCallPayloadOverrides` / `build_chain_forms_call_payload`, plus standalone function mock `mock_call_chain_forms` matching `CallChainFormsFn` with zero extra parameters and zero hidden call-recording state.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` reusable producer-contract and consumer-contract test runners (with zero producer-consumer stage pairs):
//!   - Upstream receipt-decoder error wrapper `ChainFormsReceiptDecodeError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc` or `Rc` handles and zero raw secret bytes):
//!     Enumerates `TranscriptDeclaration(ChainFormsDeclarationError)`, `DeploymentIdentity(DeploymentIdentityError)`, `MerkleRoot(MerkleCommitmentError)`, `KeyAnchor(KeyCommitmentError)`, `CredentialMaterial(CredentialFormsError)`, `RecipientEnvelope(EnvelopeFormsError)`, `DeliveryStatement(DeliveryStatementsError)`, `IntentOrVoucher(IntentAndVoucherFormsError)`, and `CompatibilitySuite(CompatibilitySuiteError)`, surfacing each wrapped receipt-decoder error intact via `std::error::Error::source`.
//!   - Four-slot producer-contract runner `run_chain_forms_producer_contract(deps: &ChainFormsProducerContractDeps, params: ChainFormsProducerContractParams, payload: ChainFormsProducerContractPayload) -> ChainFormsProducerContractReturn` (`ChainFormsProducerContractFn`, `mock_run_chain_forms_producer_contract`):
//!     - Closed check identifier `ChainFormsProducerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; `PrincipalDerivation`, `StatementTranscriptFrame`, `UnsignedIntentDigest`, `SignedIntentAssembly`, `IntentTranscriptExtraction`, exposing `ALL: [Self; 5]` in ascending `Ord` order and `const fn name(self) -> &'static str` returning `"producer_principal_derivation"` through `"producer_intent_transcript_extraction"`).
//!     - Persisted regression fixture `ChainFormsProducerRegressionCase` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub check: ChainFormsProducerContractCheck, pub operation_params: ChainFormsOperationParams, pub idempotency_key: StageIdempotencyKey, pub input: ChainFormsInput }`, `ChainFormsProducerRegressionCaseOverrides`, `build_chain_forms_producer_regression_case`).
//!     - Collaborator, parameter, payload, and outcome types:
//!       - `ChainFormsProducerContractDeps { pub member: Arc<dyn IChainFormsPort> }` (`Clone`, custom `Debug`, `Send + Sync + 'static`, `ChainFormsProducerContractDepsOverrides`, handed `build_chain_forms_producer_contract_deps`).
//!       - `ChainFormsProducerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub declaration: ChainFormsDeclaration, pub proptest_cases: u32, pub seed: [u8; 32] }`, `ChainFormsProducerContractParamsOverrides`, `build_chain_forms_producer_contract_params`).
//!       - `ChainFormsProducerContractPayload` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub regression_cases: Vec<ChainFormsProducerRegressionCase> }`, ordered replay sequence executed before seeded `proptest` samples where checks may repeat across distinct fixtures, `ChainFormsProducerContractPayloadOverrides`, `build_chain_forms_producer_contract_payload`).
//!       - `ChainFormsProducerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: ChainFormsIdentifier, pub cases_verified: usize }`, `ChainFormsProducerContractSuccessReturnOverrides`, `build_chain_forms_producer_contract_success_return`).
//!     - Uniquely owned thread-safe `ChainFormsProducerContractError` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, `ChainFormsProducerContractReturn = Result<ChainFormsProducerContractSuccessReturn, ChainFormsProducerContractError>`):
//!       - Declaration, case-count, and counter-overflow variants: `InvalidMemberDeclaration { identifier: ChainFormsIdentifier, source: ChainFormsDeclarationError }`, `ZeroProptestCases { identifier: ChainFormsIdentifier }`, and `CaseCountOverflow { cases_verified: usize }`.
//!       - Sample-refusal, descriptor, and receipt-conformance variants: `AcceptedInputRefused { check: ChainFormsProducerContractCheck, identifier: ChainFormsIdentifier, operation: ChainFormsOperationKind, source: ChainFormsError }`, `EmittedDescriptorMismatch { check: ChainFormsProducerContractCheck, identifier: ChainFormsIdentifier, operation: ChainFormsOperationKind }`, and `ReceiptConformanceFailed { check: ChainFormsProducerContractCheck, identifier: ChainFormsIdentifier, operation: ChainFormsOperationKind, source: ChainFormsReceiptDecodeError }`.
//!       - Single-use custody and determinism variants: `SingleUseAttachmentLostOrMutated { check: ChainFormsProducerContractCheck, identifier: ChainFormsIdentifier, operation: ChainFormsOperationKind }` and `NonDeterministicOutputOrTxid { check: ChainFormsProducerContractCheck, identifier: ChainFormsIdentifier, operation: ChainFormsOperationKind }`.
//!   - Four-slot consumer-contract runner `run_chain_forms_consumer_contract(deps: &ChainFormsConsumerContractDeps, params: ChainFormsConsumerContractParams, payload: ChainFormsConsumerContractPayload) -> ChainFormsConsumerContractReturn` (`ChainFormsConsumerContractFn`, `mock_run_chain_forms_consumer_contract`):
//!     - Closed check identifier `ChainFormsConsumerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; `AcceptedFormsAndBounds`, `UnacceptedDescriptorVariants`, `OutsideDeclaredLimits`, `MalformedEncodingValueRefusal`, `StatelessResumeKeyMismatch`, exposing `ALL: [Self; 5]` in ascending `Ord` order and `const fn name(self) -> &'static str` returning `"consumer_accepted_forms_and_bounds"` through `"consumer_stateless_resume_key_mismatch"`).
//!     - Persisted regression fixture `ChainFormsConsumerRegressionCase` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub check: ChainFormsConsumerContractCheck, pub operation_params: ChainFormsOperationParams, pub idempotency_key: StageIdempotencyKey, pub envelope: ChainFormsInvocationEnvelope, pub expected_single_use_count: usize }`, `ChainFormsConsumerRegressionCaseOverrides`, `build_chain_forms_consumer_regression_case`).
//!     - Collaborator, parameter, payload, and outcome types:
//!       - `ChainFormsConsumerContractDeps { pub member: Arc<dyn IChainFormsPort> }` (`Clone`, custom `Debug`, `Send + Sync + 'static`, `ChainFormsConsumerContractDepsOverrides`, handed `build_chain_forms_consumer_contract_deps`).
//!       - `ChainFormsConsumerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub declaration: ChainFormsDeclaration, pub proptest_cases: u32, pub seed: [u8; 32] }`, `ChainFormsConsumerContractParamsOverrides`, `build_chain_forms_consumer_contract_params`).
//!       - `ChainFormsConsumerContractPayload` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`; `{ pub regression_cases: Vec<ChainFormsConsumerRegressionCase> }`, ordered replay sequence executed before seeded `proptest` samples where checks may repeat across distinct fixtures, `ChainFormsConsumerContractPayloadOverrides`, `build_chain_forms_consumer_contract_payload`).
//!       - `ChainFormsConsumerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: ChainFormsIdentifier, pub cases_verified: usize }`, `ChainFormsConsumerContractSuccessReturnOverrides`, `build_chain_forms_consumer_contract_success_return`).
//!     - Uniquely owned thread-safe `ChainFormsConsumerContractError` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, `ChainFormsConsumerContractReturn = Result<ChainFormsConsumerContractSuccessReturn, ChainFormsConsumerContractError>`):
//!       - Declaration, case-count, and counter-overflow variants: `InvalidMemberDeclaration { identifier: ChainFormsIdentifier, source: ChainFormsDeclarationError }`, `ZeroProptestCases { identifier: ChainFormsIdentifier }`, and `CaseCountOverflow { cases_verified: usize }`.
//!       - Boundary-admission, form-or-bound, and malformed-or-resume outcome variants: `AcceptedBoundarySampleRefused { check: ChainFormsConsumerContractCheck, identifier: ChainFormsIdentifier, operation: ChainFormsOperationKind, source: ChainFormsError }`, `UnacceptedFormOrBoundAdmitted { check: ChainFormsConsumerContractCheck, identifier: ChainFormsIdentifier, operation: ChainFormsOperationKind }`, and `MalformedOrResumeSamplePassed { check: ChainFormsConsumerContractCheck, identifier: ChainFormsIdentifier, operation: ChainFormsOperationKind }`.
//!       - Failure-disposition, context, and single-use recovery variants: `UnexpectedErrorDispositionOrContext { check: ChainFormsConsumerContractCheck, identifier: ChainFormsIdentifier, operation: ChainFormsOperationKind, expected_disposition: ChainFormsDisposition, actual_error: ChainFormsError }` and `UnconsumedSingleUseRecoveryMismatch { check: ChainFormsConsumerContractCheck, identifier: ChainFormsIdentifier, operation: ChainFormsOperationKind, expected_inputs: usize, actual_error: ChainFormsError }`.
//!
//! Branches (`call_chain_forms`):
//! - `BRANCH-CALL-UNSELECTED-MEMBER-IDENTIFIER@v2`:
//!   Condition: `deps.members.get(&params.identifier)` returns `None` for the requested `ChainFormsIdentifier`.
//!   Decision: extracts any unconsumed move-only single-use inputs (`SingleUseWrapper`, `ClaimVoucherProduct`, `SignedIntentProduct`) from `payload.envelope` without dropping or consuming them, binds `ChainFormsErrorContext { member: ChainFormsMemberContext::Unbound, operation, stage_key: ChainFormsStageKeyContext::Bound(payload.idempotency_key) }`, and fails closed before any concrete transform executes.
//!   Dependency: `BTreeMap::get`, `ChainFormsOperationKind` from [`crate::declaration`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], `ChainFormsError::new` from [`crate::error`], `tracing::info_span!`, `tracing::warn!`, and write-only `std::time::Instant::now`.
//!   Outcome: returns `Err(ChainFormsError)` carrying `ChainFormsDisposition::PreEffectFailure`, `ChainFormsRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, and all unconsumed `ChainFormsSingleUseInput` items recovered by move; enters and exits `"call_chain_forms"` (`run_key`, `stage_identifier`, `member_identifier`, `operation`) and emits WARN `"chain_forms_call_refused"` with `duration_us`, `disposition = "pre_effect_failure"`, and secret-free `refusal_detail = %detail` (`"chain-forms member <identifier.name()> is not selected"`), verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-STATELESS-RESUME-BY-KEY-REFUSED@v2`:
//!   Condition: `deps.members.get(&params.identifier)` resolves `Some(_member)` and `payload.envelope` is `ChainFormsInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses key-only resumption fail-closed before receipt-form inspection or member execution because every `chain-forms-port` member declares `ChainFormsEffectPosture::PureStatelessTransform` with zero durable idempotency-store custody.
//!   Dependency: `BTreeMap::get`, `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], `ChainFormsError::new` from [`crate::error`], `tracing::info_span!`, `tracing::warn!`, and write-only `std::time::Instant::now`.
//!   Outcome: returns `Err(ChainFormsError)` carrying `ChainFormsDisposition::PreEffectFailure`, `ChainFormsMemberContext::Selected(params.identifier)`, `ChainFormsStageKeyContext::Bound(payload.idempotency_key)`, `ChainFormsRefusalDetail::KeyPayloadMismatch`, and zero unconsumed single-use inputs; enters and exits `"call_chain_forms"` (`run_key`, `stage_identifier`, `member_identifier`, `operation`) and emits WARN `"chain_forms_call_refused"` with `duration_us`, `disposition = "pre_effect_failure"`, and secret-free `refusal_detail = %detail` (`"idempotency key payload fingerprint mismatch"`), verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-OPERATION-OR-SLOT-DESCRIPTOR-MISMATCH@v3`:
//!   Condition: `deps.members.get(&params.identifier)` resolves `Some(_member)`, `payload.envelope` is `ChainFormsInvocationEnvelope::Fresh(input)`, and either `input`'s outer `ChainFormsInput` variant (or inner `DerivePrincipalInput` `EvmAccount`/`PqNativePrincipal` or `EncodeStatementTranscriptInput` `DeliverySettlement`/`RecipientPopRegistration` arm) disagrees with `params.operation_params`, or any received boundary product's pre-decode `form_descriptor()`, `Caip2ChainId::namespace()`, `IntentNonce::replay_mode()`, or protocol/single-use attachment presence disagrees with the declared slot expectations on `params.operation_params`.
//!   Covers `RecipientPopRegistration` verifying `pop.registry_contract.form_descriptor() == forms.principal_form` for `ChainFormsInputSlot::TargetContract` and `pop.registrant_pq_key_commitment.form_descriptor() == forms.pq_anchor_form` for `ChainFormsInputSlot::PqKeyCommitment`, unexpected or missing `SingleUseWrapper` on `RegisterDeployment`, unexpected or missing `ClaimVoucherProduct` on `ClaimEscrow`, and missing `RotationGuardedMlDsa87` `PqKeyCommitment` on `RotatePqKeyCommitment`.
//!   Decision: inspects received descriptors by shared reference alone without decoding private payload bytes or committing single-use wrappers, selects the leading mismatched `ChainFormsInputSlot` in declared slot order (attributing `TargetContract` on `RecipientPopTranscriptInput::registry_contract` mismatch and `PqKeyCommitment` on `RecipientPopTranscriptInput::registrant_pq_key_commitment` mismatch ahead of `accept_chain_forms`), and extracts all unconsumed `ChainFormsSingleUseInput` items from `input` by move (`CR-09@v3`, `LC-13@v3`).
//!   Dependency: pre-decode `form_descriptor()`, `namespace()`, and `replay_mode()` projections across [`crate::declaration`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`], plus `ChainFormsError::new` from [`crate::error`], `tracing::info_span!`, `tracing::warn!`, and write-only `std::time::Instant::now`.
//!   Outcome: returns `Err(ChainFormsError)` carrying `ChainFormsDisposition::ValueRefusal`, `ChainFormsMemberContext::Selected(params.identifier)`, `ChainFormsStageKeyContext::Bound(payload.idempotency_key)`, `ChainFormsRefusalDetail::ReceiptFormRefusal { expected_slot }`, and all unconsumed `ChainFormsSingleUseInput` values recovered by move; enters and exits `"call_chain_forms"` (`run_key`, `stage_identifier`, `member_identifier`, `operation`) and emits WARN `"chain_forms_call_refused"` with `duration_us`, `disposition = "value_refusal"`, and secret-free `refusal_detail = %detail` (`"receipt form descriptor refused for slot <expected_slot.name()>"`), verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-PRE-DECODE-ACCEPTANCE-REFUSED@v2`:
//!   Condition: `deps.members.get(&params.identifier)` resolves `Some(_member)`, `payload.envelope` is `ChainFormsInvocationEnvelope::Fresh(input)` matching `params.operation_params`'s operation variant and declared slot descriptors, and `accept_chain_forms(&ChainFormsAcceptanceDeps {}, ChainFormsAcceptanceParams { declaration: ChainFormsDeclaration::for_identifier(params.identifier), plan_params }, ChainFormsAcceptancePayload { input_forms, single_use_inspection })` (using `ChainFormsSingleUseInspection::ReceiptWrapper(wrapper.form_descriptor())` when `EncodeUnsignedIntentTranscript` carries `SingleUseAllocation(ref wrapper)` and `ChainFormsSingleUseInspection::FoldDeclarationOnly` otherwise) returns `Err(composition_refusal)` or computes output forms disagreeing with `params.operation_params`'s expected output form descriptor.
//!   Decision: maps the failing `ChainFormsCompositionRefusal` and `ChainFormsAcceptanceSlot` totally via exhaustive `match` onto its `ChainFormsInputSlot` before payload decoding or concrete invocation, and extracts all unconsumed `ChainFormsSingleUseInput` items from `input` by move (`CR-09@v3`, `LC-13@v3`).
//!   Dependency: `ChainFormsDeclaration::for_identifier` from [`crate::declaration`], `accept_chain_forms` from [`crate::acceptance`], `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`], `ChainFormsError::new` from [`crate::error`], `tracing::info_span!`, `tracing::warn!`, and write-only `std::time::Instant::now`.
//!   Outcome: returns `Err(ChainFormsError)` carrying `ChainFormsDisposition::ValueRefusal`, `ChainFormsMemberContext::Selected(params.identifier)`, `ChainFormsStageKeyContext::Bound(payload.idempotency_key)`, `ChainFormsRefusalDetail::ReceiptFormRefusal { expected_slot }`, and all unconsumed `ChainFormsSingleUseInput` values recovered by move; enters and exits `"call_chain_forms"` (`run_key`, `stage_identifier`, `member_identifier`, `operation`) and emits WARN `"chain_forms_call_refused"` with `duration_us`, `disposition = "value_refusal"`, and secret-free `refusal_detail = %detail` (`"receipt form descriptor refused for slot <expected_slot.name()>"`), verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-MEMBER-ERROR-SURFACED-INTACT@v2`:
//!   Condition: member lookup, `Fresh` envelope matching, pre-decode slot-descriptor verification, and `accept_chain_forms` all succeed, and the selected `dyn IChainFormsPort` member's dispatched operation returns `Err(member_error)`.
//!   Decision: propagates `member_error` unchanged without wrapping, reclassifying, or altering its `ChainFormsDisposition`, `ChainFormsErrorContext`, uniquely owned opaque boxed concrete `MemberSource`, `ChainFormsRefusalDetail`, or moved `unconsumed_single_use_inputs`.
//!   Dependency: `IChainFormsPort` method dispatch from [`crate::port`], `tracing::info_span!`, `tracing::warn!`, and write-only `std::time::Instant::now`.
//!   Outcome: returns `Err(member_error)` directly; enters and exits `"call_chain_forms"` (`run_key`, `stage_identifier`, `member_identifier`, `operation`) and emits WARN `"chain_forms_call_member_failed"` with `duration_us`, `disposition = member_error.disposition().name()`, and `refusal_detail = "member_source"` when `member_error.refusal_detail()` is `None` (or WARN `"chain_forms_call_refused"` with `duration_us`, `disposition`, and secret-free `refusal_detail = %detail` when `Some(detail)`), verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-DISPATCH-DERIVE-PRINCIPAL-SUCCESS@v2`:
//!   Condition: pre-decode slot-form acceptance succeeds for `ChainFormsOperationParams::DerivePrincipal(op_params)` and `ChainFormsInput::DerivePrincipal(op_input)`, and `member.derive_principal(op_params, DerivePrincipalPayload { idempotency_key: payload.idempotency_key, envelope: DerivePrincipalInvocationEnvelope::Fresh(op_input) })` returns `Ok(output)`.
//!   Decision: wraps `output` in `ChainFormsOutput::DerivePrincipal(output)` without exposing the concrete member to callers (`LC-13@v3`).
//!   Dependency: `IChainFormsPort::derive_principal` from [`crate::port`], `accept_chain_forms` from [`crate::acceptance`], `tracing::info_span!`, `tracing::info!`, and write-only `std::time::Instant::now`.
//!   Outcome: returns `Ok(ChainFormsOutput::DerivePrincipal(output))`; enters and exits `"call_chain_forms"` (`run_key`, `stage_identifier`, `member_identifier`, `operation`) and emits INFO `"chain_forms_call_succeeded"` with `duration_us` and `output_form = output.identity_form.name()`, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-DISPATCH-STATEMENT-TRANSCRIPT-SUCCESS@v3`:
//!   Condition: pre-decode slot-form acceptance succeeds for `ChainFormsOperationParams::EncodeStatementTranscript(op_params)` and `ChainFormsInput::EncodeStatementTranscript(op_input)` (covering `RecipientPopTranscriptInput::registry_contract` against `forms.principal_form` and `RecipientPopTranscriptInput::registrant_pq_key_commitment` against `forms.pq_anchor_form` alongside `caip2_chain_id`, `compatibility_statement`, and `pop_statement`), and `member.encode_statement_transcript(op_params, EncodeStatementTranscriptPayload { idempotency_key: payload.idempotency_key, envelope: EncodeStatementTranscriptInvocationEnvelope::Fresh(op_input) })` returns `Ok(output)`.
//!   Decision: forwards all verified inputs intact to `IChainFormsPort::encode_statement_transcript` and wraps `output` in `ChainFormsOutput::EncodeStatementTranscript(output)` carrying the chain-canonical delivery or recipient-PoP `ChainStatementTranscriptProduct` and `StatementTranscriptBindingSummary` (`CR-09@v3`, `LC-13@v3`).
//!   Dependency: `IChainFormsPort::encode_statement_transcript` from [`crate::port`], `accept_chain_forms` from [`crate::acceptance`], `tracing::info_span!`, `tracing::info!`, and write-only `std::time::Instant::now`.
//!   Outcome: returns `Ok(ChainFormsOutput::EncodeStatementTranscript(output))`; enters and exits `"call_chain_forms"` (`run_key`, `stage_identifier`, `member_identifier`, `operation`) and emits INFO `"chain_forms_call_succeeded"` with `duration_us` and `output_form = output.transcript_form.name()`, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-DISPATCH-UNSIGNED-INTENT-SUCCESS@v2`:
//!   Condition: pre-decode slot-form acceptance (including borrow-only `SingleUseWrapper` and `ClaimVoucherProduct` descriptor checks) succeeds for `ChainFormsOperationParams::EncodeUnsignedIntentTranscript(op_params)` and `ChainFormsInput::EncodeUnsignedIntentTranscript(op_input)`, and `member.encode_unsigned_intent_transcript(op_params, EncodeUnsignedIntentTranscriptPayload { idempotency_key: payload.idempotency_key, envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(op_input) })` returns `Ok(output)`.
//!   Decision: wraps `output` in `ChainFormsOutput::EncodeUnsignedIntentTranscript(output)` preserving the signature-free `ChainIntentTranscriptProduct` and unconsumed `returned_single_use_attachments` by move (`LC-13@v3`).
//!   Dependency: `IChainFormsPort::encode_unsigned_intent_transcript` from [`crate::port`], `accept_chain_forms` from [`crate::acceptance`], `tracing::info_span!`, `tracing::info!`, and write-only `std::time::Instant::now`.
//!   Outcome: returns `Ok(ChainFormsOutput::EncodeUnsignedIntentTranscript(output))`; enters and exits `"call_chain_forms"` (`run_key`, `stage_identifier`, `member_identifier`, `operation`) and emits INFO `"chain_forms_call_succeeded"` with `duration_us` and `output_form = output.intent_transcript_form.name()`, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-DISPATCH-ASSEMBLE-SIGNED-INTENT-SUCCESS@v2`:
//!   Condition: pre-decode slot-form acceptance succeeds for `ChainFormsOperationParams::AssembleSignedIntent(op_params)` and `ChainFormsInput::AssembleSignedIntent(op_input)`, and `member.assemble_signed_intent(op_params, AssembleSignedIntentPayload { idempotency_key: payload.idempotency_key, envelope: AssembleSignedIntentInvocationEnvelope::Fresh(op_input) })` returns `Ok(output)`.
//!   Decision: wraps `output` in `ChainFormsOutput::AssembleSignedIntent(output)` carrying the move-only `SignedIntentProduct` (`LC-13@v3`).
//!   Dependency: `IChainFormsPort::assemble_signed_intent` from [`crate::port`], `accept_chain_forms` from [`crate::acceptance`], `tracing::info_span!`, `tracing::info!`, and write-only `std::time::Instant::now`.
//!   Outcome: returns `Ok(ChainFormsOutput::AssembleSignedIntent(output))`; enters and exits `"call_chain_forms"` (`run_key`, `stage_identifier`, `member_identifier`, `operation`) and emits INFO `"chain_forms_call_succeeded"` with `duration_us` and `output_form = output.signed_intent_form.name()`, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-DISPATCH-EXTRACT-SIGNED-INTENT-SUCCESS@v2`:
//!   Condition: pre-decode slot-form acceptance succeeds for `ChainFormsOperationParams::ExtractSignedIntentTranscript(op_params)` and `ChainFormsInput::ExtractSignedIntentTranscript(op_input)`, and `member.extract_signed_intent_transcript(op_params, ExtractSignedIntentTranscriptPayload { idempotency_key: payload.idempotency_key, envelope: ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(op_input) })` returns `Ok(output)`.
//!   Decision: wraps `output` in `ChainFormsOutput::ExtractSignedIntentTranscript(output)` preserving the extracted `ChainIntentTranscriptProduct`, `ExtractedIntentSignerSummary`, and unconsumed move-only `SignedIntentProduct` (`LC-13@v3`).
//!   Dependency: `IChainFormsPort::extract_signed_intent_transcript` from [`crate::port`], `accept_chain_forms` from [`crate::acceptance`], `tracing::info_span!`, `tracing::info!`, and write-only `std::time::Instant::now`.
//!   Outcome: returns `Ok(ChainFormsOutput::ExtractSignedIntentTranscript(output))`; enters and exits `"call_chain_forms"` (`run_key`, `stage_identifier`, `member_identifier`, `operation`) and emits INFO `"chain_forms_call_succeeded"` with `duration_us` and `output_form = output.intent_transcript_form.name()`, verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//!
//! Branches (`ChainFormsCallDeps::fmt` for `std::fmt::Debug`, plus `#[cfg(any(test, feature = "test-support"))]` `ChainFormsProducerContractDeps::fmt` and `ChainFormsConsumerContractDeps::fmt`):
//! - `BRANCH-DEPS-DEBUG-IDENTIFIER-SUMMARY`:
//!   Condition: `ChainFormsCallDeps` (or under `#[cfg(any(test, feature = "test-support"))]`, `ChainFormsProducerContractDeps` or `ChainFormsConsumerContractDeps`) is formatted via `std::fmt::Debug`.
//!   Decision: renders registered `ChainFormsIdentifier::name` spellings in ascending `BTreeMap` key order (or opaque member-handle presence on contract-runner `Deps`) without requiring `Debug` on `dyn IChainFormsPort` or reading concrete state.
//!   Dependency: `ChainFormsIdentifier::name` from [`crate::declaration`] and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes deterministic secret-free diagnostic text and returns `std::fmt::Result`.
//!
//! Branches (`mock_call_chain_forms`, `mock_run_chain_forms_producer_contract`, and `mock_run_chain_forms_consumer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-SUPPORT-FUNCTION-MOCKS`:
//!   Condition: `mock_call_chain_forms`, `mock_run_chain_forms_producer_contract`, or `mock_run_chain_forms_consumer_contract` is called under `#[cfg(any(test, feature = "test-support"))]` through `CallChainFormsFn`, `ChainFormsProducerContractFn`, or `ChainFormsConsumerContractFn`.
//!   Decision: builds valid default `ChainFormsOutput` matching `(params.identifier, params.operation_params)` via [`crate::port`] output builders, `ChainFormsProducerContractSuccessReturn`, or `ChainFormsConsumerContractSuccessReturn` with zero extra parameters and zero hidden call-recording state.
//!   Dependency: `#[cfg(any(test, feature = "test-support"))]` output builders from [`crate::port`] and local contract success-return builders.
//!   Outcome: returns `Ok(ChainFormsOutput)`, `Ok(ChainFormsProducerContractSuccessReturn)`, or `Ok(ChainFormsConsumerContractSuccessReturn)`.
//!
//! Branches (`ChainFormsProducerContractCheck`, `ChainFormsConsumerContractCheck`, `ChainFormsReceiptDecodeError`, `ChainFormsProducerContractError`, and `ChainFormsConsumerContractError`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-CHECK-SPELLING-AND-DISPLAY`:
//!   Condition: any closed variant of `ChainFormsProducerContractCheck` (`5` variants) or `ChainFormsConsumerContractCheck` (`5` variants) is queried via `name(self)` or `std::fmt::Display::fmt`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct lowercase snake-case `&'static str` spelling, and `Display::fmt` writes `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: returns the exact `&'static str` spelling or `std::fmt::Result`.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE-NONE`:
//!   Condition: a direct `ChainFormsProducerContractError` or `ChainFormsConsumerContractError` variant without a wrapped `source` error (`ZeroProptestCases`, `CaseCountOverflow`, `EmittedDescriptorMismatch`, `SingleUseAttachmentLostOrMutated`, `NonDeterministicOutputOrTxid`, `UnacceptedFormOrBoundAdmitted`, `MalformedOrResumeSamplePassed`, `UnexpectedErrorDispositionOrContext`, or `UnconsumedSingleUseRecoveryMismatch`) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostics from closed identifier and check `name()` spellings and scalar counts (using `ChainFormsError`'s form-descriptor-only `Display` where an `actual_error` is inspected), and returns `None` from `Error::source`.
//!   Dependency: closed identifier `name()` methods across [`crate::declaration`] and [`crate::error`], `ChainFormsError` `Display` from [`crate::error`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text (`std::fmt::Result`) or returns `None`.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE-WRAPPED`:
//!   Condition: `ChainFormsReceiptDecodeError` or a source-wrapping `ChainFormsProducerContractError` / `ChainFormsConsumerContractError` variant (`InvalidMemberDeclaration`, `AcceptedInputRefused`, `ReceiptConformanceFailed`, or `AcceptedBoundarySampleRefused`) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostics from closed identifier `name()` spellings alongside the wrapped error's `Display`, and surfaces `Some(source)` intact from `Error::source` without erasing error-chain type recovery.
//!   Dependency: `ChainFormsDeclarationError` from [`crate::declaration`], `ChainFormsError` from [`crate::error`], upstream errors across [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text (`std::fmt::Result`) or returns `Some(source)` referencing the underlying error.
//!
//! Branches (`run_chain_forms_producer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-INVALID-DECLARATION-OR-PARAMS`:
//!   Condition: `params.declaration.validate()` returns `Err(source)` or `params.proptest_cases == 0`.
//!   Decision: fails closed before replaying persisted regressions or generating seeded producer inputs.
//!   Dependency: `ChainFormsDeclaration::validate` from [`crate::declaration`].
//!   Outcome: returns `Err(ChainFormsProducerContractError::InvalidMemberDeclaration { identifier: params.declaration.identifier, source })` or `Err(ChainFormsProducerContractError::ZeroProptestCases { identifier: params.declaration.identifier })`.
//! - `BRANCH-PRODUCER-CONTRACT-ACCEPTED-INPUT-REFUSED@v2`:
//!   Condition: any persisted `ChainFormsProducerRegressionCase` (replayed ahead of seeded `proptest` generation) or cross-product-consistent seeded `arb_*` form-builder sample across any accepted `DerivePrincipal`, `EncodeStatementTranscript`, `EncodeUnsignedIntentTranscript`, `AssembleSignedIntent`, or `ExtractSignedIntentTranscript` form combination for `params.declaration.identifier` returns `Err(source)` from `call_chain_forms`.
//!   Decision: generates cross-product-consistent accepted samples across `DeliverySettlement` (aligning `compatibility_statement` with `delivery_statement` on `chain_forms`, `suite_id`, `capability_choice`, `credential_form`, `identity_scope`, `verifier_form`, `statement_version`, `envelope_algebra`, `kem_construction`, `envelope_construction`, `proof_construction`, pairing-collaborator curve, and `PlaintextKeyed` `commitment_scheme` with `CtMerkle512_4kV1` on `Pq` and lattice statements) and `RecipientPopRegistration` (sampling `registry_contract` and `InitialMlDsa87Anchor` `registrant_pq_key_commitment` and aligning `compatibility_statement` with `pop_statement`).
//!   Also aligns `RegisterDeployment` (`IC-09`-admitted `(ReleaseCompatibilitySetProduct, DeploymentHashCardProduct)` pairs via `arb_admitted_release_and_hash_card_pair_for_form` under `ExplicitPublisherPublicRightsHolder` on `Evm` and `ExplicitPublisherConfidential` with `PostQuantumOnly` on `Pq`) and `ClaimEscrow` (`ClaimVoucherView::chain_id` aligned to `caip2_chain_id.chain_id()`), halting immediately and surfacing `source` intact (`CR-09@v3`, `LC-13@v3`).
//!   Dependency: `call_chain_forms`, `accept_chain_forms` from [`crate::acceptance`], and multi-sample `arb_*` form builders (including `arb_admitted_release_and_hash_card_pair_for_form`) across [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(ChainFormsProducerContractError::AcceptedInputRefused { check, identifier: params.declaration.identifier, operation, source })`.
//! - `BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-OR-CUSTODY-VIOLATION`:
//!   Condition: `call_chain_forms` returns `Ok(output)` for an accepted producer sample, and the emitted output's form descriptor or word layout disagrees with `accept_chain_forms`, any emitted product (`PrincipalId`, `PqKeyCommitment`, `DidDocumentAnchor`, `ChainStatementTranscriptProduct`, `ChainIntentTranscriptProduct`, or `SignedIntentProduct`) fails its owning package's `decode_receipt` conformance check, borrow-inspected single-use inputs (`SingleUseWrapper`, `ClaimVoucherProduct`, or `SignedIntentProduct`) are missing or mutated on `Ok`, or deterministic re-invocation or re-signing mutates a deterministic output or `X33` signature-free `unsigned_txid` / `encode_unsigned_frame()`.
//!   Decision: classifies the producer contract violation and preserves any underlying `ChainFormsReceiptDecodeError` intact.
//!   Dependency: `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`]; `PqKeyCommitment::decode_receipt` and `DidDocumentAnchor::decode_receipt` from [`protocol_products::key_commitment`]; `ChainStatementTranscriptProduct::decode_receipt` and `ChainIntentTranscriptProduct::decode_receipt` from [`crate::declaration`]; `SignedIntentProduct::decode_receipt`, `SignedIntentView::encode_unsigned_frame`, and `ClaimVoucherProduct::decode_receipt` from [`protocol_products::intent_and_voucher_forms`]; and test-configuration constant-time equality across [`boundary_wrappers::single_use_wrapper`] and [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(ChainFormsProducerContractError::EmittedDescriptorMismatch { .. })`, `Err(ChainFormsProducerContractError::ReceiptConformanceFailed { .. })`, `Err(ChainFormsProducerContractError::SingleUseAttachmentLostOrMutated { .. })`, or `Err(ChainFormsProducerContractError::NonDeterministicOutputOrTxid { .. })`.
//! - `BRANCH-PRODUCER-CONTRACT-SUCCESS@v2`:
//!   Condition: `params.declaration` validates, `params.proptest_cases >= 1`, and every persisted regression fixture and cross-product-consistent seeded multi-sample input across all accepted form variants and multi-input combinations for `params.declaration.identifier` (including `RecipientPopRegistration` binding `registry_contract` and `registrant_pq_key_commitment`, aligned delivery statements, `IC-09`-admitted `RegisterDeployment` release-set/hash-card pairs, and chain-id-aligned `ClaimEscrow` vouchers) emits a receipt-valid, deterministic, single-use-preserving output matching `accept_chain_forms`.
//!   Decision: increments `cases_verified` via checked `usize::checked_add(1)` (returning `CaseCountOverflow` on `None`) and returns the producer contract summary.
//!   Dependency: `call_chain_forms`, `accept_chain_forms` from [`crate::acceptance`], owning product `decode_receipt` conformance checks, and `usize::checked_add`.
//!   Outcome: returns `Ok(ChainFormsProducerContractSuccessReturn { identifier: params.declaration.identifier, cases_verified })`.
//!
//! Branches (`run_chain_forms_consumer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-INVALID-DECLARATION-OR-PARAMS`:
//!   Condition: `params.declaration.validate()` returns `Err(source)` or `params.proptest_cases == 0`.
//!   Decision: fails closed before replaying persisted regressions or generating consumer contract samples.
//!   Dependency: `ChainFormsDeclaration::validate` from [`crate::declaration`].
//!   Outcome: returns `Err(ChainFormsConsumerContractError::InvalidMemberDeclaration { identifier: params.declaration.identifier, source })` or `Err(ChainFormsConsumerContractError::ZeroProptestCases { identifier: params.declaration.identifier })`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-BOUNDARY-REFUSED`:
//!   Condition: an accepted form combination at an exact declared lower or upper bound (or a persisted `AcceptedFormsAndBounds` regression fixture) returns `Err(source)` from `call_chain_forms` or `deps.member`.
//!   Decision: halts verification immediately and surfaces `source` intact.
//!   Dependency: `call_chain_forms` and `IChainFormsPort` from [`crate::port`].
//!   Outcome: returns `Err(ChainFormsConsumerContractError::AcceptedBoundarySampleRefused { check: ChainFormsConsumerContractCheck::AcceptedFormsAndBounds, identifier: params.declaration.identifier, operation, source })`.
//! - `BRANCH-CONSUMER-CONTRACT-UNACCEPTED-OR-OUT-OF-BOUND-ADMITTED@v2`:
//!   Condition: any unaccepted closed form-descriptor variant (cross-chain `20` B versus `64` B principal/entitlement width `LC04` including `RecipientPopRegistration::registry_contract`, non-`InitialMlDsa87Anchor` `RecipientPopRegistration::registrant_pq_key_commitment`, `256`-bit versus `512`-bit word layout `BS33`, `CAIP-2` namespace `BS32`, classical `ChainedSchnorr` / `Schnorr` / `Blake3Bao1k` on `Pq` `CR-09@v3`, off-chain `Q17g` pairwise PoP with valid `registry_contract` and `registrant_pq_key_commitment`, `Grant` under `IdentityScope::Entitlement`, non-`ML-DSA-87` rotation or `Pq` signer `X33`, or secret-backed wrapper on a public chain slot) or any sample just outside a declared bound unexpectedly returns `Ok(_)` from `call_chain_forms` or `deps.member`.
//!   Decision: flags the missing consumer boundary refusal immediately.
//!   Dependency: `call_chain_forms`, `accept_chain_forms` from [`crate::acceptance`], and `IChainFormsPort` from [`crate::port`].
//!   Outcome: returns `Err(ChainFormsConsumerContractError::UnacceptedFormOrBoundAdmitted { check, identifier: params.declaration.identifier, operation })`.
//! - `BRANCH-CONSUMER-CONTRACT-MALFORMED-OR-RESUME-PASSED@v2`:
//!   Condition: any shrinking `arb_malformed_*` sample wrapped under an accepted form descriptor (including valid chain-aligned `registry_contract` and `InitialMlDsa87Anchor` `registrant_pq_key_commitment` on malformed `PopStatementProduct` cases and `arb_malformed_pq_key_commitment` on `RecipientPopRegistration::registrant_pq_key_commitment`) or any stateless `ResumeByKey` envelope unexpectedly returns `Ok(_)` from `call_chain_forms` or `deps.member`.
//!   Decision: flags the unrefused malformed encoding or stateless key-resume breach immediately.
//!   Dependency: `call_chain_forms`, `IChainFormsPort` from [`crate::port`], and `arb_malformed_*` generators across [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(ChainFormsConsumerContractError::MalformedOrResumeSamplePassed { check, identifier: params.declaration.identifier, operation })`.
//! - `BRANCH-CONSUMER-CONTRACT-DISPOSITION-OR-SINGLE-USE-RECOVERY-VIOLATION`:
//!   Condition: an unaccepted descriptor, out-of-bound value, malformed encoding, or `ResumeByKey` envelope returns `Err(actual_error)`, and `actual_error.disposition()` differs from the required disposition (`ValueRefusal` on unaccepted descriptors, out-of-bound values, and malformed encodings; `PreEffectFailure` with `KeyPayloadMismatch` on `ResumeByKey`), `actual_error.context()` disagrees with `(Selected(params.declaration.identifier), operation, Bound(idempotency_key))`, or `actual_error.unconsumed_single_use_inputs()` fails to recover every supplied `SingleUseWrapper`, `ClaimVoucherProduct`, and `SignedIntentProduct` unchanged under constant-time equality.
//!   Decision: classifies the failure-disposition, context, or single-use pre-effect recovery violation while preserving `actual_error` intact (`LC-13@v3`).
//!   Dependency: `ChainFormsError::disposition`, `ChainFormsError::context`, `ChainFormsError::refusal_detail`, and `ChainFormsError::unconsumed_single_use_inputs` from [`crate::error`].
//!   Outcome: returns `Err(ChainFormsConsumerContractError::UnexpectedErrorDispositionOrContext { .. })` or `Err(ChainFormsConsumerContractError::UnconsumedSingleUseRecoveryMismatch { .. })`.
//! - `BRANCH-CONSUMER-CONTRACT-SUCCESS@v2`:
//!   Condition: `params.declaration` validates, `params.proptest_cases >= 1`, and every persisted regression fixture, accepted form and exact-bound sample, unaccepted closed descriptor variant (including `RecipientPopRegistration` `registry_contract` and `registrant_pq_key_commitment` variants), just-outside-bound sample, shrinking `arb_malformed_*` sample under accepted descriptors (including malformed `PopStatementProduct` and malformed `RecipientPopRegistration::registrant_pq_key_commitment`), and stateless `ResumeByKey` envelope satisfies its required acceptance or `ValueRefusal` / `PreEffectFailure` and single-use move-recovery invariant.
//!   Decision: increments `cases_verified` via checked `usize::checked_add(1)` (returning `CaseCountOverflow` on `None`) and returns the consumer contract summary.
//!   Dependency: `call_chain_forms`, `IChainFormsPort` from [`crate::port`], `accept_chain_forms` from [`crate::acceptance`], upstream `arb_*` and `arb_malformed_*` generators, and `usize::checked_add`.
//!   Outcome: returns `Ok(ChainFormsConsumerContractSuccessReturn { identifier: params.declaration.identifier, cases_verified })`.
//!
//! Branches (canonical closed-set ordering across `ChainFormsCallParams` and `#[cfg(any(test, feature = "test-support"))]` `ChainFormsProducerContractCheck`, `ChainFormsConsumerContractCheck`, `ChainFormsProducerContractParams`, `ChainFormsConsumerContractParams`, `ChainFormsProducerContractSuccessReturn`, and `ChainFormsConsumerContractSuccessReturn`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `ChainFormsProducerContractCheck::ALL` and `ChainFormsConsumerContractCheck::ALL` are inspected across adjacent pairs and `BTreeSet` insertion, and ordered parameter and success-return structs (`ChainFormsCallParams`, `ChainFormsProducerContractParams`, `ChainFormsConsumerContractParams`, `ChainFormsProducerContractSuccessReturn`, `ChainFormsConsumerContractSuccessReturn`) are compared across distinct field values.
//!   Decision: derived `Ord` orders every closed check enum strictly in ascending declaration order matching its `ALL` slice and orders `ChainFormsCallParams` and contract parameter/return structs deterministically by declared field order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and ordered structs sort deterministically by field order.

mod dispatch;
mod inspect_slots;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
mod map_refusal_slots;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_cases;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_limits;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_malformed_intents;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_unaccepted;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_unaccepted_identity;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_unaccepted_intents;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_fmt;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_verify;
#[cfg(any(test, feature = "test-support"))]
mod mock_samples;
#[cfg(any(test, feature = "test-support"))]
mod mock_samples_intent;
#[cfg(any(test, feature = "test-support"))]
mod mock_samples_statement;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_acceptance_and_member_err;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_contract_and_types;
#[cfg(test)]
mod test_contract_runners;
#[cfg(test)]
mod test_dispatch_success;
#[cfg(test)]
mod test_fixture;
#[cfg(test)]
mod test_fixture_assemble;
#[cfg(test)]
mod test_fixture_extract;
#[cfg(test)]
mod test_fixture_intents;
#[cfg(test)]
mod test_fixture_statement;
#[cfg(test)]
mod test_telemetry;

pub use self::dispatch::call_chain_forms;
pub use self::interface::{
    CallChainFormsFn, ChainFormsCallDeps, ChainFormsCallParams, ChainFormsCallPayload,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    ChainFormsConsumerContractCheck, ChainFormsConsumerContractDeps,
    ChainFormsConsumerContractError, ChainFormsConsumerContractFn,
    ChainFormsConsumerContractParams, ChainFormsConsumerContractPayload,
    ChainFormsConsumerContractReturn, ChainFormsConsumerContractSuccessReturn,
    ChainFormsConsumerRegressionCase, ChainFormsProducerContractCheck,
    ChainFormsProducerContractDeps, ChainFormsProducerContractError, ChainFormsProducerContractFn,
    ChainFormsProducerContractParams, ChainFormsProducerContractPayload,
    ChainFormsProducerContractReturn, ChainFormsProducerContractSuccessReturn,
    ChainFormsProducerRegressionCase, ChainFormsReceiptDecodeError,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ChainFormsCallDepsOverrides, ChainFormsCallParamsOverrides, ChainFormsCallPayloadOverrides,
    ChainFormsConsumerContractDepsOverrides, ChainFormsConsumerContractParamsOverrides,
    ChainFormsConsumerContractPayloadOverrides, ChainFormsConsumerContractSuccessReturnOverrides,
    ChainFormsConsumerRegressionCaseOverrides, ChainFormsProducerContractDepsOverrides,
    ChainFormsProducerContractParamsOverrides, ChainFormsProducerContractPayloadOverrides,
    ChainFormsProducerContractSuccessReturnOverrides, ChainFormsProducerRegressionCaseOverrides,
    build_chain_forms_call_deps, build_chain_forms_call_params, build_chain_forms_call_payload,
    build_chain_forms_consumer_contract_deps, build_chain_forms_consumer_contract_params,
    build_chain_forms_consumer_contract_payload,
    build_chain_forms_consumer_contract_success_return, build_chain_forms_consumer_regression_case,
    build_chain_forms_producer_contract_deps, build_chain_forms_producer_contract_params,
    build_chain_forms_producer_contract_payload,
    build_chain_forms_producer_contract_success_return, build_chain_forms_producer_regression_case,
    mock_call_chain_forms, mock_run_chain_forms_consumer_contract,
    mock_run_chain_forms_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_consumer::run_chain_forms_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_producer::run_chain_forms_producer_contract;
