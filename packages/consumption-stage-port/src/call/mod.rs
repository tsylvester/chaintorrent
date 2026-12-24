//! Single `consumption-stage-port` family call entrypoint plus `test-support` producer and consumer contract runners (`EC-03` to `EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`, `XA-06`, `XA-10`) over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This folder of the separated cohesive non-irreversible read-path `consumption-stage-port` family package owns the sole family call entrypoint (`call_consumption_stage`), its collaborator map (`ConsumptionStageCallDeps`), its call parameters (`ConsumptionStageCallParams`), and the `#[cfg(any(test, feature = "test-support"))]` reusable producer-contract and consumer-contract runners (`run_consumption_stage_producer_contract` and `run_consumption_stage_consumer_contract`, supported by the private borrow-only input-form helper `extract_consumption_stage_input_forms`), with zero `reconcile`, zero `port_substitute`, zero `ResumeByKey` envelope, zero OS wall-clock or process-boundary reads in domain decisions or return values, zero concrete-specific variants, and zero leaked concrete, adapter, algebraic, or vendor types.
//!
//! Requirements:
//! - `EC-03@v2`
//! - `EC-04@v2`
//! - `EC-05@v2`
//! - `EC-06@v2`
//! - `EC-07@v2`
//! - `EC-08@v2`
//! - `CR-01@v2`
//! - `CR-04@v2`
//! - `CR-07@v2`
//! - `CR-08@v2`
//! - `XA-06@v2`
//! - `XA-10@v2`
//!
//! Architectural surface and owned types (with zero shared variant prefix or suffix across every closed enum and zero production `Default` implementations):
//! - Production family-call collaborators, parameters, and sole entrypoint:
//!   - `ConsumptionStageCallDeps` (`Send + Sync`, custom secret-free `std::fmt::Debug` rendering only registered `ConsumptionStageIdentifier::name` keys, zero `Clone`/`Copy`/`Default`): holds `pub members: BTreeMap<ConsumptionStageIdentifier, Box<dyn IConsumptionStagePort>>` mapping each constructed `consumption-stage-port` member by its closed [`crate::declaration`] identifier (`ReadPath`), holding solely the port trait objects invoked by `call_consumption_stage` with zero concrete or adapter types.
//!   - `ConsumptionStageCallParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`): holds `pub identifier: ConsumptionStageIdentifier` and `pub plan_params: ConsumptionStagePlanParams` from [`crate::declaration`].
//!   - Sole exported production function and signature returning `ConsumptionStageCallFuture<'a>` (`Pin<Box<dyn Future<Output = ConsumptionStageCallReturn> + Send + 'a>>`) from [`crate::port`] directly with zero per-function return wrapper struct:
//!     - `pub type ConsumptionStageCallFn = for<'a> fn(&'a ConsumptionStageCallDeps, ConsumptionStageCallParams, ConsumptionStagePayload) -> ConsumptionStageCallFuture<'a>;`
//!     - `pub fn call_consumption_stage<'a>(deps: &'a ConsumptionStageCallDeps, params: ConsumptionStageCallParams, payload: ConsumptionStagePayload) -> ConsumptionStageCallFuture<'a>`
//!   - Direct `tracing` instrumentation and cancel safety: runs every invocation inside a `tracing::info_span!("consumption_stage_call", ...)` carrying non-secret `run_key` metadata (`execution_scope_kind`, `correlation_id`, `issued_at_unix_millis`), `stage_id` (`stage_identity_digest`, `operation`), and `member_id` (`identifier.name()`) from [`boundary_wrappers::idempotency_primitives`] and [`crate::declaration`].
//!     Enters the span per poll without holding a span guard or lock guard across any `.await` point, and captures monotonic `duration_micros` (`u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)` via `std::time::Instant::now()`, strictly for observability telemetry without influencing any branch decision, return value, or error payload).
//!     Emits secret-free structured outcome events inside that span carrying `duration_micros`, outcome classification, and, on error, `disposition`, `failed_capability`, `recovery_action`, `refusal_detail_kind`, `has_member_source`, and `unconsumed_single_use_count` rendered as closed identifiers and form descriptors, plus structured bound events naming governing settings (`max_batch_size`, `MAX_DECRYPT_PIECE_RANGE_COUNT`, `pending_settlement_backoff`) whenever a bound or retry ceiling is reached (`CR-07`, `EC-08`, `XA-10`).
//!     `#[cfg(test)]` verification covers `"consumption_stage_call"` spans, `INFO`/`WARN` outcome events, and setting-named bound events (`"MAX_DECRYPT_PIECE_RANGE_COUNT"`, `"max_batch_size"`, `"pending_settlement_backoff"`) exclusively via `telemetry_capture::capture::arm` (target `"consumption_stage_port::call"`, bounded `max_records`, zero local subscriber or harness).
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//! - Reusable contract-runner surface behind `#[cfg(any(test, feature = "test-support"))]` (exercising concrete `IConsumptionStagePort` implementations exclusively through `call_consumption_stage` and `admit_consumption_stage_composition`, with zero producer-consumer stage pairs and zero `port_substitute`):
//!   - Sample-budget constants: `MIN_CONTRACT_SAMPLES_PER_SLOT: u16 = 1` and `MAX_CONTRACT_SAMPLES_PER_SLOT: u16 = 64` bounding seeded `proptest` malformed-encoding execution inside test cost budgets while exercising every slot generator.
//!   - Closed contract check and conformance-defect identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each exposing `ALL` in strictly ascending derived `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`):
//!     - `ConsumptionStageContractCheck`: `AcceptedOperationCoverage`, `ProducerAcceptanceAdmission`, `ProducerOutputFormConformance`, `ProducerSecretFreeDiagnostics`, `ConsumerAcceptedCaseExecution`, `ConsumerUnacceptedVariantRefusal`, `ConsumerDeclaredBoundEnforcement`, `ConsumerMalformedEncodingValueRefusal`, `ConsumerSingleUseMoveRecovery`, and `ConsumerOperationMismatchAndPairwiseRefusal`.
//!     - `ConsumptionStageConformanceDefect`: `AuthorizationPageOffsetMismatch`, `AuthorizationResultCountExceedsLimit`, `AuthorizationContextBindingMismatch`, `AuthorizedDecisionWithoutAgreedQuorumOrFreshDevice`, `AuthorizedDecisionBelowMinimumTier`, `DecryptDeploymentIdReceiptInvalid`, `DecryptDeploymentOrGroupBindingMismatch`, `DecryptPieceRangeCountMismatch`, `DecryptPlaintextDisclosureModeMismatch`, `DecryptPlaintextSliceReceiptInvalid`, `DecryptPlaintextRootBindingMismatch`, `IntervalZeroizationActionMismatch`, `IntervalRetainedSingleUseFormsMismatch`, and `SecretMaterialLeakedInDiagnostics`.
//!   - Shared contract collaborator struct `ConsumptionStageContractDeps<'a>` (custom secret-free `Debug` rendering `declaration.identifier().name()`, zero `Clone`/`Copy`/`Default`): `{ pub call_deps: &'a ConsumptionStageCallDeps, pub declaration: &'a ConsumptionStageMemberDeclaration }`.
//!   - Producer-contract types and runner (four-slot standalone signature returning a `Send` future directly without pulling an async runtime crate into `consumption-stage-port`):
//!     - `ConsumptionStageProducerCase` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`): `{ pub plan_params: ConsumptionStagePlanParams, pub payload: ConsumptionStagePayload }`.
//!     - `ConsumptionStageProducerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero `Default`): `{ pub identifier: ConsumptionStageIdentifier }`.
//!     - `ConsumptionStageProducerContractPayload` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`): `{ pub cases: Vec<ConsumptionStageProducerCase> }`.
//!     - `ConsumptionStageProducerContractSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub cases_verified: usize, pub verified_operations: BTreeSet<ConsumptionOperationKind> }`.
//!     - `ConsumptionStageProducerContractReturn = Result<ConsumptionStageProducerContractSuccessReturn, ConsumptionStageContractError>`, `ConsumptionStageProducerContractFuture<'a> = Pin<Box<dyn Future<Output = ConsumptionStageProducerContractReturn> + Send + 'a>>`, `ConsumptionStageProducerContractFn = for<'a> fn(&'a ConsumptionStageContractDeps<'a>, ConsumptionStageProducerContractParams, ConsumptionStageProducerContractPayload) -> ConsumptionStageProducerContractFuture<'a>`, and `pub fn run_consumption_stage_producer_contract<'a>(deps: &'a ConsumptionStageContractDeps<'a>, params: ConsumptionStageProducerContractParams, payload: ConsumptionStageProducerContractPayload) -> ConsumptionStageProducerContractFuture<'a>`.
//!   - Consumer-contract types and runner (four-slot standalone signature returning a `Send` future directly):
//!     - `ConsumptionStageConsumerBaselineUnwrap` (`Clone`, custom form-descriptor-only `Debug`, zero `Default`): holds `pub plan_params: ConsumptionStagePlanParams`, `pub execution_context: ConsumptionStageExecutionContext`, and the cloneable non-single-use baseline fields of `UnwrapAndDecryptGroupInput` (`attempt_context`, `hash_card`, `compatibility_statement`, `release_compatibility_set`, `piece_geometry`, `group_index`, `ciphertext_slice`, `sidecar_slice`, `plaintext_root`, `plaintext_outboard`, `verification_secret`, `ciphertext_locator`, `sidecar_locator`, `parameter_set`, `envelope`, `envelope_secret_key`, `sidecar_entry`, `piece_range_count`) so the runner substitutes each `protocol-products` malformed-encoding sample alongside freshly generated identical control and probe `MemoryOnly` `ConsumptionDecryptSingleUseInputs` pairs for constant-time move-recovery verification (`CR-07`).
//!     - `ConsumptionStageConsumerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero `Default`): `{ pub identifier: ConsumptionStageIdentifier, pub seed: u64, pub malformed_samples_per_slot: u16 }`.
//!     - `ConsumptionStageConsumerContractPayload` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`): `{ pub accepted_cases: Vec<ConsumptionStageProducerCase>, pub baseline_unwrap: Option<ConsumptionStageConsumerBaselineUnwrap> }`.
//!     - `ConsumptionStageConsumerContractSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub accepted_cases_verified: usize, pub unaccepted_variants_refused: usize, pub bound_checks_verified: usize, pub malformed_samples_refused: usize, pub single_use_recoveries_verified: usize }`.
//!     - `ConsumptionStageConsumerContractReturn = Result<ConsumptionStageConsumerContractSuccessReturn, ConsumptionStageContractError>`, `ConsumptionStageConsumerContractFuture<'a> = Pin<Box<dyn Future<Output = ConsumptionStageConsumerContractReturn> + Send + 'a>>`, `ConsumptionStageConsumerContractFn = for<'a> fn(&'a ConsumptionStageContractDeps<'a>, ConsumptionStageConsumerContractParams, ConsumptionStageConsumerContractPayload) -> ConsumptionStageConsumerContractFuture<'a>`, and `pub fn run_consumption_stage_consumer_contract<'a>(deps: &'a ConsumptionStageContractDeps<'a>, params: ConsumptionStageConsumerContractParams, payload: ConsumptionStageConsumerContractPayload) -> ConsumptionStageConsumerContractFuture<'a>`.
//!   - Secret-free uniquely owned contract error `ConsumptionStageContractError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, delegating `Error::source` to `Some(refusal)` on `ProducerInputRejectedByAcceptance` and `ConsumerBaselineRejectedByAcceptance`, and `None` on all other variants):
//!     - Setup, coverage, and producer variants: `EmptyContractCases`, `InvalidSampleCount { actual_samples: u16, min_samples: u16, max_samples: u16 }`, `MissingAcceptedOperationCoverage { missing_operation: ConsumptionOperationKind }`, `MissingBaselineUnwrapForConsumerContract`, `UnselectedContractIdentifier { identifier: ConsumptionStageIdentifier }`, `ProducerInputRejectedByAcceptance { case_index: usize, refusal: ConsumptionStageCompositionRefusal }`, `ConsumerBaselineRejectedByAcceptance { refusal: ConsumptionStageCompositionRefusal }`, `ProducerCallFailed { case_index: usize, disposition: ConsumptionStageDisposition, refusal_detail: Option<ConsumptionStageRefusalDetail>, has_member_source: bool }`, `ProducerOutputOperationMismatch { case_index: usize, expected_operation: ConsumptionOperationKind }`, and `ProducerOutputConformanceViolation { case_index: usize, check: ConsumptionStageContractCheck, defect: ConsumptionStageConformanceDefect }`.
//!     - Consumer-contract acceptance and bound variants: `ConsumerAcceptedCaseFailed { case_index: usize, disposition: ConsumptionStageDisposition, refusal_detail: Option<ConsumptionStageRefusalDetail>, has_member_source: bool }`, `UnacceptedVariantAdmitted { check: ConsumptionStageContractCheck, slot: ConsumptionInputSlot }`, `DeclaredBoundAdmittanceViolation { check: ConsumptionStageContractCheck, slot: ConsumptionInputSlot }`, and `DeclaredBoundRefusalViolation { check: ConsumptionStageContractCheck, slot: ConsumptionInputSlot }`.
//!     - Malformed-encoding, single-use recovery, and diagnostic variants: `MalformedEncodingAccepted { slot: ConsumptionInputSlot, sample_index: u16 }`, `MalformedEncodingWrongDisposition { slot: ConsumptionInputSlot, sample_index: u16, actual_disposition: ConsumptionStageDisposition }`, `SingleUseMoveRecoveryViolation { slot: ConsumptionInputSlot, expected_count: usize, actual_count: usize }`, `DiagnosticSecretLeakDetected { check: ConsumptionStageContractCheck }`, and `OperationMismatchOrPairwiseAccepted { slot: ConsumptionInputSlot }`.
//!   - Private borrow-only input-form helper `extract_consumption_stage_input_forms(input: &ConsumptionStageInput) -> ConsumptionStageInputForms`: internal to `#[cfg(any(test, feature = "test-support"))]` contract runners so `call_consumption_stage` remains the folder's sole exported production function; projects closed form descriptors from `&ConsumptionStageInput` into `ConsumptionStageInputForms` ([`crate::acceptance`]) without decoding payload bytes, touching raw secret material, or consuming move-only single-use decrypt wrappers (`EC-03`, `EC-06`, `EC-07`, `EC-08`, `CR-07`).
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `ConsumptionStageCallDeps`, `ConsumptionStageCallParams`, `ConsumptionStageContractDeps` (taking handed `&'a ConsumptionStageCallDeps` and `&'a ConsumptionStageMemberDeclaration` ahead of `overrides`), `ConsumptionStageProducerCase`, `ConsumptionStageProducerContractParams`, `ConsumptionStageProducerContractPayload`, `ConsumptionStageProducerContractSuccessReturn`, `ConsumptionStageConsumerBaselineUnwrap`, `ConsumptionStageConsumerContractParams`, `ConsumptionStageConsumerContractPayload`, and `ConsumptionStageConsumerContractSuccessReturn` (zero enum builders on closed enums), plus exact-signature function mocks `mock_call_consumption_stage` (`ConsumptionStageCallFn`), `mock_run_consumption_stage_producer_contract` (`ConsumptionStageProducerContractFn`), and `mock_run_consumption_stage_consumer_contract` (`ConsumptionStageConsumerContractFn`) with zero extra parameters and zero configuration bags.
//!
//! Branches (`extract_consumption_stage_input_forms`, private `#[cfg(any(test, feature = "test-support"))]` helper):
//! - `BRANCH-EXTRACT-INPUT-FORMS-AUTHORIZE-ATTEMPT`: Condition: `input` is `ConsumptionStageInput::AuthorizeAttempt(authorize_input)`.
//!   Decision: borrows every `AttemptContext` in `authorize_input.attempt_contexts` and collects `AttemptContext::form_summary` into an ordered `BTreeSet<AttemptContextFormSummary>` without reading runtime payload proofs or mutating caller order (`EC-03`, `EC-04`, `EC-05`, `XA-06`).
//!   Dependency: `AttemptContext::form_summary`.
//!   Outcome: returns `ConsumptionStageInputForms::AuthorizeAttempt(AuthorizeAttemptInputForms { attempt_context_forms })`.
//! - `BRANCH-EXTRACT-INPUT-FORMS-UNWRAP-AND-DECRYPT`: Condition: `input` is `ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(unwrap_input)`.
//!   Decision: borrows every product wrapper's closed form descriptor, maps `unwrap_input.sidecar_slice.form()` exhaustively onto the corresponding `MerkleRootForm` variant (`Sidecar` -> `MerkleRootForm::Sidecar`, non-`Sidecar` slice roles -> matching non-`Sidecar` `MerkleRootForm` so `admit_consumption_stage_composition` fails closed), and collects `ConsumptionDecryptSingleUseInputs::form_descriptor` into `BTreeSet<SingleUseFormDescriptor>` without decoding encodings or consuming move-only single-use inputs (`EC-06`, `EC-07`, `CR-01`, `CR-04`, `CR-07`, `CR-08`).
//!   Dependency: `AttemptContext::form_summary`, product `form` / `form_descriptor` accessors across [`protocol_products::compatibility_suite`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::capsule_and_key_forms`], and `ConsumptionDecryptSingleUseInputs::form_descriptor`.
//!   Outcome: returns `ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(UnwrapAndDecryptGroupInputForms { .. })`.
//! - `BRANCH-EXTRACT-INPUT-FORMS-INTERVAL-ZEROIZATION`: Condition: `input` is `ConsumptionStageInput::EvaluateIntervalZeroization(zeroization_input)`.
//!   Decision: borrows `zeroization_input.attempt_context.form_summary()` and collects `ConsumptionDecryptSingleUseInputs::form_descriptor` across `zeroization_input.live_single_use_inputs` into `BTreeSet<SingleUseFormDescriptor>` without consuming live single-use inputs (`EC-04`, `EC-08`, `CR-07`).
//!   Dependency: `AttemptContext::form_summary` and `ConsumptionDecryptSingleUseInputs::form_descriptor`.
//!   Outcome: returns `ConsumptionStageInputForms::EvaluateIntervalZeroization(EvaluateIntervalZeroizationInputForms { attempt_context_form, live_single_use_forms })`.
//!
//! Branches (`ConsumptionStageCallDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CALL-DEPS-DEBUG-SECRET-FREE`: Condition: `ConsumptionStageCallDeps` is formatted via `std::fmt::Debug`.
//!   Decision: emits struct diagnostic output listing only the ordered `ConsumptionStageIdentifier::name` spellings of registered keys in `self.members`, exposing zero member internals or secret material (`CR-07`).
//!   Dependency: `ConsumptionStageIdentifier::name` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free collaborator-key diagnostic text and returns `std::fmt::Result`.
//!
//! Branches (`call_consumption_stage`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.members.get(&params.identifier)` returns `None`.
//!   Decision: refuses dispatch ahead of any member invocation inside the `consumption_stage_call` span, extracts any carried single-use decrypt inputs from `payload.input` in caller slot order (retaining all entries up to `MAX_DECRYPT_PIECE_RANGE_COUNT` by move while zeroizing any overflow tail on drop and emitting a bound event naming `MAX_DECRYPT_PIECE_RANGE_COUNT`), constructs `ConsumptionStageError::try_from_refusal` (`ValueRefusal`, `params.plan_params.operation()`, `FamilyDispatch`, `AlignPlanDeclarationAndRetry`, `UnselectedIdentifier { identifier: params.identifier }`), and emits a secret-free outcome event carrying `duration_micros` (`EC-03`, `CR-07`).
//!   Dependency: `BTreeMap::get`, `ConsumptionStageError::try_from_refusal`, and `tracing` span/event macros.
//!   Outcome: returns `ConsumptionStageCallFuture` resolving to `Err(ConsumptionStageError)` with `UnselectedIdentifier` and moved unconsumed single-use inputs.
//! - `BRANCH-CALL-OPERATION-INPUT-MISMATCH@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(_)`, and `payload.input`'s operation arm disagrees with `params.plan_params.operation()`.
//!   Decision: refuses mismatched operation/input pairs fail-closed before calling `IConsumptionStagePort::invoke` (`EC-03`), extracts any carried single-use decrypt inputs by move (retaining all entries up to `MAX_DECRYPT_PIECE_RANGE_COUNT` while zeroizing any overflow tail on drop and emitting a bound event naming `MAX_DECRYPT_PIECE_RANGE_COUNT`), constructs `ConsumptionStageError::try_from_refusal` (`ValueRefusal`, `params.plan_params.operation()`, `ReceiptValidation`, `AlignPlanDeclarationAndRetry`, `ReceiptFormRefusal { expected_slot }` using `ConsumptionInputSlot::AttemptContext` on `AuthorizeAttempt`/`EvaluateIntervalZeroization` and `ConsumptionInputSlot::HashCard` on `UnwrapCredentialAndDecryptGroup`), and emits a secret-free outcome event carrying `duration_micros` (`EC-03`, `CR-07`).
//!   Dependency: `ConsumptionStagePlanParams::operation`, `ConsumptionStageError::try_from_refusal`, and `tracing` span/event macros.
//!   Outcome: returns `ConsumptionStageCallFuture` resolving to `Err(ConsumptionStageError)` with `ReceiptFormRefusal` and moved unconsumed single-use inputs.
//! - `BRANCH-CALL-SINGLE-USE-BATCH-EXCEEDS-MAX@v2`: Condition: member is registered, operation matches `payload.input`, and `payload.input` carries more than `usize::try_from(MAX_DECRYPT_PIECE_RANGE_COUNT)` (`1_024`) single-use decrypt inputs (`UnwrapCredentialAndDecryptGroup::single_use_decrypt_inputs` or `EvaluateIntervalZeroization::live_single_use_inputs`).
//!   Decision: refuses oversized single-use batches ahead of member invocation, emits a structured bound event naming `MAX_DECRYPT_PIECE_RANGE_COUNT`, preserves the leading `MAX_DECRYPT_PIECE_RANGE_COUNT` single-use inputs by move while zeroizing the overflow tail in place on drop (`CR-07`, `EC-08`), constructs `ConsumptionStageError::try_from_refusal` (`ValueRefusal`, `params.plan_params.operation()`, `ReceiptValidation`, `AlignPlanDeclarationAndRetry`, `ReceiptFormRefusal { expected_slot: ConsumptionInputSlot::SingleUseDecryptInput }`), and emits a secret-free outcome event carrying `duration_micros`.
//!   Dependency: `usize::try_from`, `ConsumptionStageError::try_from_refusal`, and `tracing` span/event macros.
//!   Outcome: returns `ConsumptionStageCallFuture` resolving to `Err(ConsumptionStageError)` with `ReceiptFormRefusal { expected_slot: ConsumptionInputSlot::SingleUseDecryptInput }`.
//! - `BRANCH-CALL-BATCH-OR-RANGE-OUT-OF-BOUNDS@v2`: Condition: member is registered, operation matches `payload.input`, single-use input count is within `MAX_DECRYPT_PIECE_RANGE_COUNT`, and either `AuthorizeAttemptInput` has `attempt_contexts.is_empty()`, `attempt_contexts.len() > usize::from(params.plan_params.max_batch_size())`, `page_limit == 0`, or `page_limit > params.plan_params.max_batch_size()`, OR `UnwrapAndDecryptGroupInput` has `piece_range_count < MIN_DECRYPT_PIECE_RANGE_COUNT` or `piece_range_count > MAX_DECRYPT_PIECE_RANGE_COUNT`.
//!   Decision: refuses out-of-bounds authorization batch slices (`EC-05`) and out-of-bounds decrypt piece-range counts (`EC-07`, `CR-01`) ahead of member invocation, emits a structured bound event naming `max_batch_size` or `MAX_DECRYPT_PIECE_RANGE_COUNT`, returns all unconsumed single-use decrypt inputs unchanged by move (`CR-07`), constructs `ConsumptionStageError::try_from_refusal` (`ValueRefusal`, `params.plan_params.operation()`, `ReceiptValidation`, `AlignPlanDeclarationAndRetry`, `ReceiptFormRefusal { expected_slot }` using `AttemptContext` on `AuthorizeAttempt` and `PieceGeometry` on `UnwrapCredentialAndDecryptGroup`), and emits a secret-free outcome event carrying `duration_micros`.
//!   Dependency: `ConsumptionStagePlanParams::max_batch_size`, `ConsumptionStageError::try_from_refusal`, and `tracing` span/event macros.
//!   Outcome: returns `ConsumptionStageCallFuture` resolving to `Err(ConsumptionStageError)` with `ReceiptFormRefusal` and moved unconsumed single-use inputs.
//! - `BRANCH-CALL-MEMBER-SUCCESS@v2`: Condition: member is registered, all pre-dispatch checks pass, `member.invoke(ConsumptionStagePortParams { plan_params: params.plan_params }, payload).await` returns `Ok(output)`, and `output`'s arm matches `params.plan_params.operation()`.
//!   Decision: polls the member future inside the `consumption_stage_call` span without holding a span guard across `.await`, verifies operation/output parity, and emits a secret-free structured outcome event recording `duration_micros`, `operation`, `member_id`, and non-secret output classification (`EC-03` to `EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`, `XA-06`, `XA-10`).
//!   Dependency: `IConsumptionStagePort::invoke` and `tracing` span/event macros.
//!   Outcome: returns `ConsumptionStageCallFuture` resolving to `Ok(output)` directly.
//! - `BRANCH-CALL-MEMBER-OUTPUT-OPERATION-MISMATCH@v2`: Condition: member is registered, pre-dispatch checks pass, and `member.invoke(...).await` returns `Ok(output)` whose `ConsumptionStageOutput` arm disagrees with `params.plan_params.operation()`.
//!   Decision: refuses wrong-operation outputs fail-closed at the family boundary (`EC-03`), extracts any `retained_single_use_inputs` carried by a mismatched `IntervalZeroization` output (bounded to `MAX_DECRYPT_PIECE_RANGE_COUNT`, zeroizing any overflow tail on drop and emitting a bound event naming `MAX_DECRYPT_PIECE_RANGE_COUNT`), constructs `ConsumptionStageError::try_from_refusal` (`ValueRefusal`, `params.plan_params.operation()`, `FamilyDispatch`, `InspectMemberDiagnosticsAndEscalate`, `ReceiptFormRefusal { expected_slot }` using `ConsumptionInputSlot::AttemptContext` on `AuthorizeAttempt`/`EvaluateIntervalZeroization` and `ConsumptionInputSlot::HashCard` on `UnwrapCredentialAndDecryptGroup`), and emits a secret-free outcome event carrying `duration_micros` (`CR-07`).
//!   Dependency: `IConsumptionStagePort::invoke`, `ConsumptionStageError::try_from_refusal`, and `tracing` span/event macros.
//!   Outcome: returns `ConsumptionStageCallFuture` resolving to `Err(ConsumptionStageError)` with `ValueRefusal` and `ReceiptFormRefusal { expected_slot }`.
//! - `BRANCH-CALL-MEMBER-ERROR@v2`: Condition: member is registered, pre-dispatch checks pass, and `member.invoke(...).await` returns `Err(error)` whose `refusal_detail()` is not `Some(ConsumptionStageRefusalDetail::PendingSettlementRetryExhausted { .. })`.
//!   Decision: emits a secret-free structured outcome event inside the `consumption_stage_call` span recording `duration_micros`, `disposition`, `failed_capability`, `recovery_action`, `refusal_detail_kind`, `has_member_source`, and `unconsumed_single_use_count`, and forwards `error` unchanged preserving opaque member-source downcasting and moved single-use inputs (`EC-03` to `EC-08`, `CR-07`, `XA-06`).
//!   Dependency: `IConsumptionStagePort::invoke`, `ConsumptionStageError` accessors, and `tracing` span/event macros.
//!   Outcome: returns `ConsumptionStageCallFuture` resolving to `Err(error)` unchanged.
//! - `BRANCH-CALL-MEMBER-RETRY-EXHAUSTED@v2`: Condition: member is registered, pre-dispatch checks pass, and `member.invoke(...).await` returns `Err(error)` with `error.refusal_detail()` equal to `Some(ConsumptionStageRefusalDetail::PendingSettlementRetryExhausted { ceiling_report })`.
//!   Decision: emits a structured bound event naming `pending_settlement_backoff` (`attempts_made`, `max_attempts`, `max_delay_millis`, `total_deadline_millis`) alongside the secret-free outcome event carrying `duration_micros` inside the `consumption_stage_call` span, and forwards `error` unchanged (`EC-05`, `XA-10`).
//!   Dependency: `IConsumptionStagePort::invoke`, `ConsumptionStageError::refusal_detail`, `PendingSettlementCeilingReport` accessors, and `tracing` span/event macros.
//!   Outcome: returns `ConsumptionStageCallFuture` resolving to `Err(error)` unchanged.
//!
//! Branches (`ConsumptionStageContractCheck`, `ConsumptionStageConformanceDefect`, and `ConsumptionStageContractError`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-CLOSED-SET-ORDER`: Condition: `ALL` on `ConsumptionStageContractCheck` and `ConsumptionStageConformanceDefect` is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every closed identifier variant in strictly ascending `ALL` order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//! - `BRANCH-CONTRACT-IDENTIFIER-SPELLING`: Condition: any `ConsumptionStageContractCheck` or `ConsumptionStageConformanceDefect` variant is queried via `name(self)`.
//!   Decision: exhaustive `match` projects each variant onto its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`: Condition: any `ConsumptionStageContractError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: formats secret-free diagnostic text from closed identifiers and counts alone, returning `Some(refusal)` from `source()` on `ProducerInputRejectedByAcceptance` and `ConsumerBaselineRejectedByAcceptance` and `None` on every other variant (`CR-07`).
//!   Dependency: closed identifier `name` methods and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and returns the exact `Option<&(dyn std::error::Error + 'static)>` source.
//!
//! Branches (`run_consumption_stage_producer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-EMPTY-OR-INCOMPLETE-COVERAGE`: Condition: `payload.cases.is_empty()` or `payload.cases` omits an operation listed in `deps.declaration.accepted_operations()`.
//!   Decision: refuses vacuous or partial producer-contract runs before invoking any member, reporting `EmptyContractCases` or the lowest uncovered `ConsumptionOperationKind` in ascending `Ord` order (`EC-03`).
//!   Dependency: `ConsumptionStageMemberDeclaration::accepted_operations` and `BTreeSet::difference`.
//!   Outcome: resolves to `Err(ConsumptionStageContractError::EmptyContractCases)` or `Err(ConsumptionStageContractError::MissingAcceptedOperationCoverage { missing_operation })`.
//! - `BRANCH-PRODUCER-CONTRACT-UNSELECTED-IDENTIFIER`: Condition: case coverage passes and `!deps.call_deps.members.contains_key(&params.identifier)` or `params.identifier != deps.declaration.identifier()`.
//!   Decision: refuses running producer contracts against an unregistered or declaration-mismatched identifier (`EC-03`).
//!   Dependency: `BTreeMap::contains_key` and `ConsumptionStageMemberDeclaration::identifier`.
//!   Outcome: resolves to `Err(ConsumptionStageContractError::UnselectedContractIdentifier { identifier: params.identifier })`.
//! - `BRANCH-PRODUCER-CONTRACT-INPUT-REJECTED-BY-ACCEPTANCE`: Condition: coverage and identifier checks pass and `admit_consumption_stage_composition(deps.declaration, &case.plan_params, &extract_consumption_stage_input_forms(&case.payload.input))` returns `Err(refusal)` for some case at `case_index`.
//!   Decision: refuses producer cases whose input forms or plan parameters are not admitted by `deps.declaration` before exercising the member (`EC-03` to `EC-08`, `CR-01`, `CR-04`, `CR-08`, `XA-06`).
//!   Dependency: `extract_consumption_stage_input_forms` and `admit_consumption_stage_composition` from [`crate::acceptance`].
//!   Outcome: resolves to `Err(ConsumptionStageContractError::ProducerInputRejectedByAcceptance { case_index, refusal })`.
//! - `BRANCH-PRODUCER-CONTRACT-CALL-FAILED`: Condition: acceptance admits the case and `call_consumption_stage` returns `Err(error)`.
//!   Decision: captures secret-free failure metadata (`disposition`, cloned `refusal_detail`, `has_member_source`) and fails the producer contract (`EC-03` to `EC-08`, `XA-06`, `XA-10`).
//!   Dependency: `call_consumption_stage` and `ConsumptionStageError` accessors.
//!   Outcome: resolves to `Err(ConsumptionStageContractError::ProducerCallFailed { case_index, disposition, refusal_detail, has_member_source })`.
//! - `BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-VIOLATION`: Condition: `call_consumption_stage` returns `Ok(output)` that disagrees with the `ConsumptionOutputFormDescriptor` computed by `admit_consumption_stage_composition` — wrong operation arm, `AttemptAuthorization` page-offset/limit/context-order/quorum-freshness/min-tier mismatch (`EC-04`, `EC-05`, `XA-06`), `DecryptedPieceGroup` `DeploymentId::decode_receipt` failure, deployment/group/piece-range mismatch, Option C1 disclosure-mode mismatch, or `MerkleVerifiedSliceProduct::decode_receipt` / root-binding failure (`EC-06`, `EC-07`, `CR-01`), or `IntervalZeroization` action mismatch against `IntervalZeroizationAction::resolve_for_transfer_tier` or retained single-use form mismatch (`EC-04`, `EC-08`, `CR-07`).
//!   Decision: fails closed on the exact conformance violation against the owning product package's receipt decoders and computed output form descriptor.
//!   Dependency: `DeploymentId::decode_receipt` ([`protocol_products::deployment_identity`]), `MerkleVerifiedSliceProduct::decode_receipt` ([`protocol_products::merkle_commitment`]), `IntervalZeroizationAction::resolve_for_transfer_tier`, and `ConsumptionOutputFormDescriptor`.
//!   Outcome: resolves to `Err(ConsumptionStageContractError::ProducerOutputOperationMismatch { .. })` or `Err(ConsumptionStageContractError::ProducerOutputConformanceViolation { case_index, check: ProducerOutputFormConformance, defect })`.
//! - `BRANCH-PRODUCER-CONTRACT-SECRET-LEAK-IN-DIAGNOSTICS`: Condition: output conformance passes and `format!("{output:?}")` leaks raw bytes of any carried `MemoryOnly` single-use secret (`CR-07`, `EC-08`).
//!   Decision: fails closed whenever secret material appears in diagnostic rendering.
//!   Dependency: `std::fmt::Debug` and `SingleUseWrapper` / `SecretWrapper` test-support inspection.
//!   Outcome: resolves to `Err(ConsumptionStageContractError::ProducerOutputConformanceViolation { case_index, check: ProducerSecretFreeDiagnostics, defect: SecretMaterialLeakedInDiagnostics })`.
//! - `BRANCH-PRODUCER-CONTRACT-SUCCESS`: Condition: every submitted case is admitted by `admit_consumption_stage_composition`, covers every operation in `deps.declaration.accepted_operations()`, succeeds through `call_consumption_stage`, passes all receipt-decoder and output-form conformance checks, and keeps diagnostics secret-free (`EC-03` to `EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`, `XA-06`, `XA-10`).
//!   Decision: records total verified cases and the ordered `BTreeSet<ConsumptionOperationKind>` of verified operations.
//!   Dependency: `admit_consumption_stage_composition`, `call_consumption_stage`, and product receipt decoders.
//!   Outcome: resolves to `Ok(ConsumptionStageProducerContractSuccessReturn { cases_verified, verified_operations })`.
//!
//! Branches (`run_consumption_stage_consumer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-COVERAGE`: Condition: `params.malformed_samples_per_slot` lies outside `MIN_CONTRACT_SAMPLES_PER_SLOT..=MAX_CONTRACT_SAMPLES_PER_SLOT` (`1..=64`), `payload.accepted_cases.is_empty()`, `payload.accepted_cases` omits an operation in `deps.declaration.accepted_operations()`, `deps.declaration.accepted_operations()` contains `UnwrapCredentialAndDecryptGroup` with `payload.baseline_unwrap.is_none()`, or `payload.baseline_unwrap` fails `admit_consumption_stage_composition`.
//!   Decision: refuses invalid sample budgets, empty/incomplete accepted coverage, missing unwrap baseline templates, or unadmitted baselines before running probes (`EC-03`, `XA-10`).
//!   Dependency: `ConsumptionStageMemberDeclaration::accepted_operations`, `extract_consumption_stage_input_forms`, and `admit_consumption_stage_composition`.
//!   Outcome: resolves to `Err(ConsumptionStageContractError)` (`InvalidSampleCount`, `EmptyContractCases`, `MissingAcceptedOperationCoverage`, `MissingBaselineUnwrapForConsumerContract`, or `ConsumerBaselineRejectedByAcceptance`).
//! - `BRANCH-CONSUMER-CONTRACT-UNSELECTED-IDENTIFIER`: Condition: parameter and coverage checks pass and `!deps.call_deps.members.contains_key(&params.identifier)` or `params.identifier != deps.declaration.identifier()`.
//!   Decision: refuses running consumer contracts against an unregistered or declaration-mismatched identifier (`EC-03`).
//!   Dependency: `BTreeMap::contains_key` and `ConsumptionStageMemberDeclaration::identifier`.
//!   Outcome: resolves to `Err(ConsumptionStageContractError::UnselectedContractIdentifier { identifier: params.identifier })`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-CASE-FAILED`: Condition: any accepted case in `payload.accepted_cases` fails `call_consumption_stage`.
//!   Decision: fails the consumer contract when an accepted form combination does not succeed (`EC-03` to `EC-08`, `CR-01`, `CR-04`, `CR-08`, `XA-06`).
//!   Dependency: `call_consumption_stage` and `ConsumptionStageError` accessors.
//!   Outcome: resolves to `Err(ConsumptionStageContractError::ConsumerAcceptedCaseFailed { case_index, disposition, refusal_detail, has_member_source })`.
//! - `BRANCH-CONSUMER-CONTRACT-UNACCEPTED-VARIANT-VIOLATION`: Condition: any variant outside `deps.declaration`'s accepted sets across the closed `ALL` sets of `ConsumptionOperationKind`, `DeploymentHashCardFormDescriptor`, `CompatibilityStatementFormDescriptor`, `ReleaseCompatibilitySetFormDescriptor`, `PieceGeometryForm`, `GroupIndexForm`, `CommitmentSchemeId`, `PlaintextRootDisclosureMode`, `MerkleOutboardForm`, `SwarmLocatorForm`, `CredentialForm`, `EnvelopeAlgebraIdentifier` (including `Q17g` pairwise algebras), `SidecarWrapSuiteIdentifier`, `SuiteChainFormsIdentifier`, and `HandshakeKeyCommitmentFormDescriptor`, or any unaccepted or non-`MemoryOnly` `SingleUseFormDescriptor` variant outside `deps.declaration.accepted_single_use_decrypt_forms()`, is admitted by `admit_consumption_stage_composition` (`CR-01`, `CR-04`, `CR-07`, `CR-08`, `EC-06`, `EC-07`, `EC-08`).
//!   Decision: fails closed when an unaccepted closed descriptor variant is admitted rather than refused.
//!   Dependency: `admit_consumption_stage_composition` and closed descriptor `ALL` slices.
//!   Outcome: resolves to `Err(ConsumptionStageContractError::UnacceptedVariantAdmitted { check: ConsumerUnacceptedVariantRefusal, slot })`.
//! - `BRANCH-CONSUMER-CONTRACT-BOUND-ENFORCEMENT-VIOLATION`: Condition: acceptance fails at a declared bound (`min_quorum_configured_nodes`, `min_quorum_required_agreements`, `max_freshness_window_seconds` for `τ_soft`/`τ_wallet`, `max_pending_settlement_attempts`, `max_batch_size`) OR fails to refuse just outside a declared bound (via `checked_sub(1)` / `checked_add(1)` on `admit_consumption_stage_composition`, declaration constructors, or `call_consumption_stage` for batch size and `piece_range_count` bounds `0` and `MAX_DECRYPT_PIECE_RANGE_COUNT + 1`) (`EC-04`, `EC-05`, `CR-01`, `XA-06`, `XA-10`).
//!   Decision: fails closed whenever a declared bound is rejected at the boundary or admitted one step outside it.
//!   Dependency: `admit_consumption_stage_composition`, `call_consumption_stage`, and checked integer arithmetic (`checked_add`, `checked_sub`).
//!   Outcome: resolves to `Err(ConsumptionStageContractError::DeclaredBoundAdmittanceViolation { .. })` or `Err(ConsumptionStageContractError::DeclaredBoundRefusalViolation { .. })`.
//! - `BRANCH-CONSUMER-CONTRACT-MALFORMED-ENCODING-VIOLATION`: Condition: any seeded `proptest` sample from the owning `protocol-products` shrinking malformed-encoding generators injected under a valid accepted form descriptor into `baseline_unwrap` (or into `AttemptContext` under `ConsumptionInputSlot::AttemptContext`) succeeds or returns a disposition other than `ConsumptionStageDisposition::ValueRefusal` (`EC-04`, `EC-06`, `EC-07`, `CR-01`, `CR-04`, `CR-08`).
//!   Covers `arb_malformed_deployment_id`, `arb_malformed_parameter_set_digest`, `arb_malformed_principal_id`, `arb_malformed_entitlement_id`, `arb_malformed_handshake_key_commitment`, `arb_malformed_interval_index`, `arb_malformed_deployment_hash_card_product`, `arb_malformed_compatibility_statement_product`, `arb_malformed_release_compatibility_set_product`, `arb_malformed_piece_geometry_product`, `arb_malformed_group_index_product`, `arb_malformed_merkle_verified_slice_product`, `arb_malformed_merkle_root_product`, `arb_malformed_merkle_outboard_product`, `arb_malformed_merkle_verification_secret_product`, `arb_malformed_swarm_locator_product_for_form`, `arb_malformed_parameter_set_product`, `arb_malformed_envelope_product`, `arb_malformed_envelope_secret_key_product`, `arb_malformed_sidecar_entry_product`, `arb_malformed_single_use_encapsulated_key_product`, and `arb_malformed_single_use_piece_group_key_product`.
//!   Decision: fails closed when malformed wire bytes under an accepted form descriptor do not yield `ConsumptionStageDisposition::ValueRefusal`.
//!   Dependency: `proptest::test_runner::TestRunner`, `protocol-products` `arb_malformed_*` generators, and `call_consumption_stage`.
//!   Outcome: resolves to `Err(ConsumptionStageContractError::MalformedEncodingAccepted { slot, sample_index })` or `Err(ConsumptionStageContractError::MalformedEncodingWrongDisposition { slot, sample_index, actual_disposition })`.
//! - `BRANCH-CONSUMER-CONTRACT-SINGLE-USE-RECOVERY-VIOLATION`: Condition: any `ValueRefusal` raised during malformed-encoding, out-of-bounds-range, operation-mismatch, or pairwise-envelope probes fails to return the exact unconsumed `MemoryOnly` `ConsumptionDecryptSingleUseInputs` by move in caller order matching the control copies under test-support constant-time equality (`CR-07`, `EC-08`).
//!   Decision: fails closed whenever single-use decrypt inputs are dropped, reordered, or altered on pre-effect refusal.
//!   Dependency: `ConsumptionStageError::into_unconsumed_single_use_inputs` and test-support constant-time `PartialEq` (`subtle::ConstantTimeEq`).
//!   Outcome: resolves to `Err(ConsumptionStageContractError::SingleUseMoveRecoveryViolation { slot, expected_count, actual_count })`.
//! - `BRANCH-CONSUMER-CONTRACT-OPERATION-MISMATCH-OR-PAIRWISE-VIOLATION`: Condition: a mismatched `(plan_params.operation(), payload.input)` probe (`EC-03`) or a `Q17g` pairwise `EnvelopeProduct` / `EnvelopeSecretKeyProduct` probe (`CR-04`, `EC-06`) succeeds or returns a disposition other than `ConsumptionStageDisposition::ValueRefusal`.
//!   Decision: fails closed when cross-operation separation or pairwise-algebra exclusion is breached.
//!   Dependency: `call_consumption_stage` and [`protocol_products::envelope_and_pop_forms`] pairwise form builders.
//!   Outcome: resolves to `Err(ConsumptionStageContractError::OperationMismatchOrPairwiseAccepted { slot })`.
//! - `BRANCH-CONSUMER-CONTRACT-DIAGNOSTIC-SECRET-LEAK`: Condition: any error `Debug` or `Display` string produced during consumer-contract probes contains raw bytes of any carried `MemoryOnly` single-use secret (`CR-07`, `EC-08`).
//!   Decision: fails closed whenever raw secret bytes appear in diagnostic formatting.
//!   Dependency: `std::fmt::Debug` and `std::fmt::Display`.
//!   Outcome: resolves to `Err(ConsumptionStageContractError::DiagnosticSecretLeakDetected { check: ConsumerSingleUseMoveRecovery })`.
//! - `BRANCH-CONSUMER-CONTRACT-SUCCESS`: Condition: every accepted case succeeds, every unaccepted closed descriptor variant is refused, every declared bound holds at the bound and fails just outside it, every seeded malformed-encoding, operation-mismatch, and pairwise-envelope probe fails with `ValueRefusal`, every carried single-use decrypt input returns unchanged by move under constant-time equality, and all diagnostics remain secret-free (`EC-03` to `EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`, `XA-06`, `XA-10`).
//!   Decision: tallies verified accepted cases, unaccepted variant refusals, bound checks, malformed samples, and single-use move recoveries using checked arithmetic.
//!   Dependency: `admit_consumption_stage_composition`, `call_consumption_stage`, `protocol-products` generators, and `usize::checked_add`.
//!   Outcome: resolves to `Ok(ConsumptionStageConsumerContractSuccessReturn { accepted_cases_verified, unaccepted_variants_refused, bound_checks_verified, malformed_samples_refused, single_use_recoveries_verified })`.

#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_bounds;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_malformed;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_malformed_unwrap;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_probes;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_unaccepted;
#[cfg(any(test, feature = "test-support"))]
mod contract_forms;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer_checks;
#[cfg(any(test, feature = "test-support"))]
mod contract_types;
mod dispatch;
mod dispatch_helpers;
mod instrumentation;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_builders;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_dispatch;
#[cfg(test)]
mod test_call_post_dispatch;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_support_ops;
#[cfg(test)]
mod test_support_port;
#[cfg(test)]
mod test_support_receipts;
#[cfg(test)]
mod test_telemetry;

#[cfg(any(test, feature = "test-support"))]
pub use self::contract_consumer::run_consumption_stage_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::contract_producer::run_consumption_stage_producer_contract;
pub use self::dispatch::call_consumption_stage;
pub use self::interface::{
    ConsumptionStageCallDeps, ConsumptionStageCallFn, ConsumptionStageCallParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    ConsumptionStageConformanceDefect, ConsumptionStageConsumerBaselineUnwrap,
    ConsumptionStageConsumerContractFn, ConsumptionStageConsumerContractFuture,
    ConsumptionStageConsumerContractParams, ConsumptionStageConsumerContractPayload,
    ConsumptionStageConsumerContractReturn, ConsumptionStageConsumerContractSuccessReturn,
    ConsumptionStageContractCheck, ConsumptionStageContractDeps, ConsumptionStageContractError,
    ConsumptionStageProducerCase, ConsumptionStageProducerContractFn,
    ConsumptionStageProducerContractFuture, ConsumptionStageProducerContractParams,
    ConsumptionStageProducerContractPayload, ConsumptionStageProducerContractReturn,
    ConsumptionStageProducerContractSuccessReturn, MAX_CONTRACT_SAMPLES_PER_SLOT,
    MIN_CONTRACT_SAMPLES_PER_SLOT,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ConsumptionStageCallDepsOverrides, ConsumptionStageCallParamsOverrides,
    ConsumptionStageConsumerBaselineUnwrapOverrides,
    ConsumptionStageConsumerContractParamsOverrides,
    ConsumptionStageConsumerContractPayloadOverrides,
    ConsumptionStageConsumerContractSuccessReturnOverrides, ConsumptionStageContractDepsOverrides,
    ConsumptionStageProducerCaseOverrides, ConsumptionStageProducerContractParamsOverrides,
    ConsumptionStageProducerContractPayloadOverrides,
    ConsumptionStageProducerContractSuccessReturnOverrides, build_consumption_stage_call_deps,
    build_consumption_stage_call_params, build_consumption_stage_consumer_baseline_unwrap,
    build_consumption_stage_consumer_contract_params,
    build_consumption_stage_consumer_contract_payload,
    build_consumption_stage_consumer_contract_success_return,
    build_consumption_stage_contract_deps, build_consumption_stage_producer_case,
    build_consumption_stage_producer_contract_params,
    build_consumption_stage_producer_contract_payload,
    build_consumption_stage_producer_contract_success_return, mock_call_consumption_stage,
    mock_run_consumption_stage_consumer_contract, mock_run_consumption_stage_producer_contract,
};
