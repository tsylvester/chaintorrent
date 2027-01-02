//! Single `claim-verifier-port` family call entrypoint plus `test-support` producer and consumer contract runners (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`) over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-call folder owns the sole production entrypoint `call_claim_verifier` into `claim-verifier-port` alongside the `#[cfg(any(test, feature = "test-support"))]` reusable producer-contract and consumer-contract test runners (`run_claim_verifier_producer_contract` and `run_claim_verifier_consumer_contract`), with zero process-boundary collaborators, zero concrete or adapter package dependencies, and zero vendor types.
//! Callers invoke every `claim-verifier-port` member exclusively through `call_claim_verifier` over a `BTreeMap` of dynamically dispatchable `Arc<dyn IClaimVerifierPort>` collaborators keyed by closed `ClaimVerifierIdentifier`, receiving `ClaimVerifierOutput` or `ClaimVerifierError` directly inside `ClaimVerifierCallFuture` with no per-function return wrapper and with every unconsumed single-use input (`SingleUseWrapper` or `ClaimVoucherProduct`) recovered by move on any refusal or pre-effect failure (`PC-06`).
//! Because every `claim-verifier-port` member is strictly non-irreversible (`ClaimVerifierFinalityMode::NonIrreversible`, `ClaimVerifierCrashRepetitionMode::IdempotentWithoutCustody`, with zero durable idempotency-store custody and zero `reconcile` surface), every invocation supplies a fresh `ClaimVerifierPayload` with zero `ResumeByKey` envelope and forwards it directly without reading raw proof material, private voucher encodings, or opaque member error text (`PC-06`).
//!
//! Requirements:
//! - `PC-03`
//! - `PC-04`
//! - `PC-06@v3`
//! - `PC-07`
//! - `XA-11`
//! - `X33`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Production family-call entrypoint and named signature aliases:
//!   - `ClaimVerifierCallDeps` (`Clone`, custom metadata-only `std::fmt::Debug`, `Send + Sync`, zero production `Default`, all fields public):
//!     - Holds `pub members: BTreeMap<ClaimVerifierIdentifier, Arc<dyn IClaimVerifierPort>>` over [`crate::declaration`] and [`crate::port`], keyed by totally ordered closed `ClaimVerifierIdentifier` with zero concrete, adapter, or vendor types and holding only the member ports `call_claim_verifier` dispatches to.
//!     - Custom `std::fmt::Debug` renders only the sorted `ClaimVerifierIdentifier` keys present in `members` without requiring `Debug` on `IClaimVerifierPort` or exposing collaborator state.
//!   - `ClaimVerifierCallParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`, all fields public):
//!     - Holds `pub plan_params: ClaimVerifierPlanParams` from [`crate::declaration`], carrying the admitted `member_id: ClaimVerifierIdentifier` alongside `operation_kind`, `caip2_chain_id`, `required_voucher_version`, `required_tls_profile_form`, `admitted_proof_classes`, `admitted_verifier_key_forms`, `allow_rotated_keys_for_verification`, `max_voucher_ttl_seconds`, `call_deadline_millis`, and `max_retry_attempts` with zero collaborator handles and zero duplicated identifier fields.
//!   - Payload and return types reused directly with zero per-function return wrapper:
//!     - Consumes move-only `ClaimVerifierPayload` from [`crate::declaration`] (carrying deterministic `ClaimVerifierCallContext` with narrowed `ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] and `call_timestamp_unix_seconds`, plus `ClaimVerifierPayloadBody` over `VoucherRequest`, `KeyQuery`, and `VoucherVerification`).
//!     - Returns `ClaimVerifierCallFuture<'a>` (`Pin<Box<dyn Future<Output = ClaimVerifierPortReturn> + Send + 'a>>`) from [`crate::port`], resolving directly to `ClaimVerifierPortReturn` (`Result<ClaimVerifierOutput, ClaimVerifierError>` over [`crate::declaration`] and [`crate::error`]).
//!   - `ClaimVerifierCallFn = for<'a> fn(&'a ClaimVerifierCallDeps, ClaimVerifierCallParams, ClaimVerifierPayload) -> ClaimVerifierCallFuture<'a>` and `pub fn call_claim_verifier<'a>(deps: &'a ClaimVerifierCallDeps, params: ClaimVerifierCallParams, payload: ClaimVerifierPayload) -> ClaimVerifierCallFuture<'a>`.
//!   - Cancel-safe and lock-free across `.await`: dropping the returned `ClaimVerifierCallFuture<'a>` drops the delegated `IClaimVerifierPort::invoke` future cleanly without holding any lock guard across an `.await` point.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` — call builders, function mocks, and reusable producer-contract and consumer-contract test runners:
//!   - Production-slot builders and function mock:
//!     - `ClaimVerifierCallDepsOverrides` (`Default`, `pub members: Option<BTreeMap<ClaimVerifierIdentifier, Arc<dyn IClaimVerifierPort>>>`) and `build_claim_verifier_call_deps(overrides: ClaimVerifierCallDepsOverrides) -> ClaimVerifierCallDeps` (defaulting omitted `members` to an empty `BTreeMap::new()` with zero concrete, adapter, or port-substitute dependency).
//!     - `ClaimVerifierCallParamsOverrides` (`Default`, `pub plan_params: Option<ClaimVerifierPlanParams>`) and `build_claim_verifier_call_params(overrides: ClaimVerifierCallParamsOverrides) -> ClaimVerifierCallParams` (delegating omitted `plan_params` to `build_claim_verifier_plan_params(Default::default())` from [`crate::declaration`]).
//!     - Function mock `mock_call_claim_verifier` matching `ClaimVerifierCallFn` with identical signature, identical return type, and zero extra parameters, returning an immediately ready `ClaimVerifierCallFuture<'a>` resolving to `Ok(build_claim_verifier_output(Default::default()))` from [`crate::declaration`].
//!   - Reusable four-slot producer-contract test runner (`run_claim_verifier_producer_contract`) proving every emitted `ClaimVerifierOutput` from a member under test matches the `ClaimVerifierOutputFormDescriptor` computed by `admit_claim_verifier_composition` ([`crate::acceptance`]) and passes receipt-decoder, key-status, `PC-06` zero-raw-proof-exposure, and `X33` signature-byte-independent preimage conformance across all accepted input forms:
//!     - `ClaimVerifierProducerContractDeps` (`Clone`, custom keys-only `std::fmt::Debug`, `Send + Sync`, zero production `Default`; `pub call_deps: ClaimVerifierCallDeps`).
//!     - `ClaimVerifierProducerContractParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`; `pub declaration: ClaimVerifierMemberDeclaration`, `pub bound_signature_schemes: BTreeSet<SignatureSchemeId>` over [`protocol_products::key_commitment`]).
//!     - `ClaimVerifierProducerContractCase` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `PartialEq`, `Eq`, zero production `Default`; `pub plan_params: ClaimVerifierPlanParams`, `pub key_status_expectation: ClaimVerifierKeyStatusExpectation`, `pub payload: ClaimVerifierPayload`) and `ClaimVerifierProducerContractPayload` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `PartialEq`, `Eq`, zero production `Default`; `pub cases: Vec<ClaimVerifierProducerContractCase>`).
//!     - `ClaimVerifierProducerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, zero production `Default`; `pub cases_verified: usize`).
//!     - Uniquely owned move-only secret-free error `ClaimVerifierProducerContractError` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, delegating `Error::source` solely on `AcceptanceRefused`, `ClaimVerifier`, and `VoucherDecodeFailed`):
//!       - Suite and dispatch variants: `EmptyCases`, `PlanMemberMismatch { case_index: usize, expected_member: ClaimVerifierIdentifier, actual_member: ClaimVerifierIdentifier }`, `AcceptanceRefused { case_index: usize, refusal: ClaimVerifierCompositionRefusal }`, `ClaimVerifier { case_index: usize, error: ClaimVerifierError }`, and `OutputFormMismatch { case_index: usize, expected_form: ClaimVerifierOutputFormDescriptor, actual_form: ClaimVerifierOutputFormDescriptor }`.
//!       - Output conformance variants: `VoucherDecodeFailed { case_index: usize, operation_kind: ClaimVerifierOperationKind, reason: IntentAndVoucherFormsError }`, `ProofMaterialCommitReceiptMismatch { case_index: usize, expected_form: SingleUseFormDescriptor, actual_form: SingleUseFormDescriptor }`, `VoucherMetadataMismatch { case_index: usize, operation_kind: ClaimVerifierOperationKind }`, and `QueriedKeysFilterMismatch { case_index: usize }`.
//!     - Named aliases and entrypoint: `ClaimVerifierProducerContractReturn = Result<ClaimVerifierProducerContractSuccessReturn, ClaimVerifierProducerContractError>`, `ClaimVerifierProducerContractFuture<'a> = Pin<Box<dyn Future<Output = ClaimVerifierProducerContractReturn> + Send + 'a>>`, `ClaimVerifierProducerContractFn = for<'a> fn(&'a ClaimVerifierProducerContractDeps, ClaimVerifierProducerContractParams, ClaimVerifierProducerContractPayload) -> ClaimVerifierProducerContractFuture<'a>`, and `pub fn run_claim_verifier_producer_contract<'a>(deps: &'a ClaimVerifierProducerContractDeps, params: ClaimVerifierProducerContractParams, payload: ClaimVerifierProducerContractPayload) -> ClaimVerifierProducerContractFuture<'a>`.
//!   - Reusable four-slot consumer-contract test runner (`run_claim_verifier_consumer_contract`) proving every accepted form and declared bound extreme succeeds, every unaccepted closed form-descriptor variant and just-outside-bound descriptor is refused, and every malformed encoding or invalid value under an accepted form descriptor (including `arb_malformed_claim_voucher_product` from [`protocol_products::intent_and_voucher_forms`], revoked verifier keys under `PC-07`, and explicit `VoucherNonce` replays under `X33`) fails with `ClaimVerifierDisposition::ValueRefusal` while returning every unconsumed single-use input (`SingleUseWrapper` or `ClaimVoucherProduct`) intact by move (`PC-06`):
//!     - Closed section identifier `ClaimVerifierConsumerContractSection` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Accepted`, `RefusedForm`, `ValueRefusal`), exposing `ALL: [Self; 3]` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` (`"accepted"`, `"refused_form"`, `"value_refusal"`).
//!     - `ClaimVerifierConsumerContractDeps` (`Clone`, custom keys-only `std::fmt::Debug`, `Send + Sync`, zero production `Default`; `pub call_deps: ClaimVerifierCallDeps`).
//!     - `ClaimVerifierConsumerContractParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`; `pub declaration: ClaimVerifierMemberDeclaration`, `pub bound_signature_schemes: BTreeSet<SignatureSchemeId>`).
//!     - `ClaimVerifierConsumerRefusedFormCase` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `PartialEq`, `Eq`, zero production `Default`; `pub plan_params: ClaimVerifierPlanParams`, `pub input_form: ClaimVerifierInputFormDescriptor`, `pub key_status_expectation: ClaimVerifierKeyStatusExpectation`, `pub runtime_payload: Option<ClaimVerifierPayload>`).
//!     - `ClaimVerifierConsumerValueRefusalCase` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `PartialEq`, `Eq`, zero production `Default`; `pub plan_params: ClaimVerifierPlanParams`, `pub key_status_expectation: ClaimVerifierKeyStatusExpectation`, `pub payload: ClaimVerifierPayload`).
//!     - `ClaimVerifierConsumerContractPayload` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `PartialEq`, `Eq`, zero production `Default`; `pub accepted_cases: Vec<ClaimVerifierProducerContractCase>`, `pub refused_form_cases: Vec<ClaimVerifierConsumerRefusedFormCase>`, `pub value_refusal_cases: Vec<ClaimVerifierConsumerValueRefusalCase>`).
//!     - `ClaimVerifierConsumerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, zero production `Default`; `pub accepted_cases_verified: usize`, `pub refused_form_cases_verified: usize`, `pub value_refusal_cases_verified: usize`).
//!     - Uniquely owned move-only secret-free error `ClaimVerifierConsumerContractError` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, delegating `Error::source` solely on `ProducerContractFailure`, `ValueRefusalAcceptanceRefused`, and `UnexpectedErrorDisposition`):
//!       - Suite and accepted-section variants: `EmptySection { section: ClaimVerifierConsumerContractSection }`, `PlanMemberMismatch { section: ClaimVerifierConsumerContractSection, case_index: usize, expected_member: ClaimVerifierIdentifier, actual_member: ClaimVerifierIdentifier }`, and `ProducerContractFailure(ClaimVerifierProducerContractError)`.
//!       - Refused-form section variants: `RefusedFormUnexpectedlyAdmitted { case_index: usize, computed_output_form: ClaimVerifierOutputFormDescriptor }`, `RefusedFormRuntimePayloadFormMismatch { case_index: usize, expected_input_form: ClaimVerifierInputFormDescriptor, actual_input_form: ClaimVerifierInputFormDescriptor }`, and `RefusedFormUnexpectedSuccess { case_index: usize, output_form: ClaimVerifierOutputFormDescriptor }`.
//!       - Value-refusal and recovery variants: `ValueRefusalAcceptanceRefused { case_index: usize, refusal: ClaimVerifierCompositionRefusal }`, `ValueRefusalUnexpectedSuccess { case_index: usize, output_form: ClaimVerifierOutputFormDescriptor }`, `UnexpectedErrorDisposition { section: ClaimVerifierConsumerContractSection, case_index: usize, expected_disposition: ClaimVerifierDisposition, error: ClaimVerifierError }`, and `UnconsumedInputNotRecovered { section: ClaimVerifierConsumerContractSection, case_index: usize, operation_kind: ClaimVerifierOperationKind }`.
//!     - Named aliases and entrypoint: `ClaimVerifierConsumerContractReturn = Result<ClaimVerifierConsumerContractSuccessReturn, ClaimVerifierConsumerContractError>`, `ClaimVerifierConsumerContractFuture<'a> = Pin<Box<dyn Future<Output = ClaimVerifierConsumerContractReturn> + Send + 'a>>`, `ClaimVerifierConsumerContractFn = for<'a> fn(&'a ClaimVerifierConsumerContractDeps, ClaimVerifierConsumerContractParams, ClaimVerifierConsumerContractPayload) -> ClaimVerifierConsumerContractFuture<'a>`, and `pub fn run_claim_verifier_consumer_contract<'a>(deps: &'a ClaimVerifierConsumerContractDeps, params: ClaimVerifierConsumerContractParams, payload: ClaimVerifierConsumerContractPayload) -> ClaimVerifierConsumerContractFuture<'a>`.
//!   - Contract-runner builders and function mocks (composing upstream builders from [`crate::declaration`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`], with zero enum builders on `ClaimVerifierConsumerContractSection`, `ClaimVerifierProducerContractError`, or `ClaimVerifierConsumerContractError`):
//!     - `<Type>Overrides` and `build_<type>` for `ClaimVerifierProducerContractDeps`, `ClaimVerifierProducerContractParams` (defaulting omitted `bound_signature_schemes` to `declaration.required_signature_schemes().clone()`), `ClaimVerifierProducerContractCase`, `ClaimVerifierProducerContractPayload`, `ClaimVerifierProducerContractSuccessReturn`, `ClaimVerifierConsumerContractDeps`, `ClaimVerifierConsumerContractParams` (defaulting omitted `bound_signature_schemes` to `declaration.required_signature_schemes().clone()`), `ClaimVerifierConsumerRefusedFormCase`, `ClaimVerifierConsumerValueRefusalCase`, `ClaimVerifierConsumerContractPayload`, and `ClaimVerifierConsumerContractSuccessReturn`.
//!     - Function mocks `mock_run_claim_verifier_producer_contract` (`ClaimVerifierProducerContractFn`) and `mock_run_claim_verifier_consumer_contract` (`ClaimVerifierConsumerContractFn`), returning immediately ready futures resolving to built `ClaimVerifierProducerContractSuccessReturn` / `ClaimVerifierConsumerContractSuccessReturn` defaults with zero extra parameters.
//!
//! Branches (`ClaimVerifierCallDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CALL-DEPS-DEBUG-KEYS-ONLY`: Condition: `ClaimVerifierCallDeps` is formatted via `std::fmt::Debug`. Decision: renders a `debug_struct` listing only the sorted `ClaimVerifierIdentifier` keys present in `self.members`, never formatting collaborator internals or secret bytes (`PC-06`). Dependency: `BTreeMap::keys` and `std::fmt::Formatter::debug_struct`. Outcome: writes key-only diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`call_claim_verifier`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.members.get(&params.plan_params.member_id())` returns `None`.
//!   Decision: refuses dispatch without invoking any port collaborator; moves any carried single-use input out of `payload.body` by exhaustive `match` into `ClaimVerifierUnconsumedInput` (`VoucherRequest` -> `VoucherRequest(Some(raw_proof_material))`, `KeyQuery` -> `KeyQuery`, `VoucherVerification` -> `VoucherVerification(Some(Box::new(voucher)))`); constructs `ClaimVerifierError::family_refusal(ClaimVerifierRefusalConstructorParams { member_id, unconsumed, detail: ClaimVerifierRefusalDetail::UnselectedIdentifier })` (`PC-06`).
//!   Dependency: `ClaimVerifierPlanParams::member_id`, `BTreeMap::get`, and `ClaimVerifierError::family_refusal`.
//!   Outcome: returns a `Send` `ClaimVerifierCallFuture<'a>` resolving to `Err(ClaimVerifierError)` with disposition `ClaimVerifierDisposition::ValueRefusal`, detail `ClaimVerifierRefusalDetail::UnselectedIdentifier`, recovery action `ClaimVerifierRecoveryAction::SelectConfiguredMember`, and unconsumed single-use input recoverable by move via `into_unconsumed`.
//! - `BRANCH-CALL-MEMBER-DISPATCH-SUCCESS@v2`: Condition: `deps.members.get(&params.plan_params.member_id())` returns `Some(member)` and `member.invoke(ClaimVerifierPortParams { plan_params: params.plan_params }, payload)` resolves to `Ok(output)`.
//!   Decision: forwards `ClaimVerifierPortParams { plan_params: params.plan_params }` and `payload` unchanged to the selected `IClaimVerifierPort` without holding any lock guard across `.await` and without reading raw proof material or private voucher encodings (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
//!   Dependency: `ClaimVerifierPlanParams::member_id`, `BTreeMap::get`, and `IClaimVerifierPort::invoke`.
//!   Outcome: returns `Ok(ClaimVerifierOutput)` directly with zero per-function return wrapper and zero mutation.
//! - `BRANCH-CALL-MEMBER-DISPATCH-ERROR@v3`: Condition: `deps.members.get(&params.plan_params.member_id())` returns `Some(member)` and `member.invoke(ClaimVerifierPortParams { plan_params: params.plan_params }, payload)` resolves to `Err(err)`.
//!   Decision: preserves `err` unchanged without altering its disposition or `member_refusal_category`, discarding or converting its opaque member source, or consuming its moved `ClaimVerifierUnconsumedInput` (`PC-06`, `PC-07`, `XA-11`, `X33`).
//!   Dependency: `ClaimVerifierPlanParams::member_id`, `BTreeMap::get`, and `IClaimVerifierPort::invoke`.
//!   Outcome: returns `Err(ClaimVerifierError)` unchanged with its disposition, `member_refusal_category`, opaque member source or refusal detail, recovery action, and unconsumed single-use input intact.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `ClaimVerifierConsumerContractSection` `ALL`/`Ord`/`name` and contract-deps `std::fmt::Debug`):
//! - `BRANCH-CONTRACT-SECTION-ORDER-AND-SPELLING`: Condition: `ClaimVerifierConsumerContractSection::ALL` is inspected across adjacent pairs and `BTreeSet` insertion, and `name(self)` is queried on `Accepted`, `RefusedForm`, and `ValueRefusal`. Decision: derived `Ord` ranks variants in strictly ascending `ALL` order, and exhaustive `match` maps each variant to its distinct lowercase snake-case spelling (`"accepted"`, `"refused_form"`, `"value_refusal"`). Dependency: `Ord::cmp`. Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name` returns the exact `&'static str` spelling.
//! - `BRANCH-CONTRACT-DEPS-DEBUG-KEYS-ONLY`: Condition: `ClaimVerifierProducerContractDeps` or `ClaimVerifierConsumerContractDeps` is formatted via `std::fmt::Debug`. Decision: delegates to `ClaimVerifierCallDeps::fmt` to render only the sorted `ClaimVerifierIdentifier` keys present in `call_deps.members`. Dependency: `ClaimVerifierCallDeps::fmt` and `std::fmt::Formatter::debug_struct`. Outcome: writes key-only diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_claim_verifier_producer_contract`):
//! - `BRANCH-PRODUCER-EMPTY-CASES`: Condition: `payload.cases.is_empty()`. Decision: refuses an empty producer-contract suite so zero-case invocations cannot pass vacuously. Dependency: none. Outcome: returns `Err(ClaimVerifierProducerContractError::EmptyCases)`.
//! - `BRANCH-PRODUCER-PLAN-MEMBER-MISMATCH`: Condition: `payload.cases` is non-empty and a case at `case_index` carries `case.plan_params.member_id() != params.declaration.member_id()`. Decision: refuses plan parameters targeting a different member identifier than `params.declaration`. Dependency: `ClaimVerifierPlanParams::member_id` and `ClaimVerifierMemberDeclaration::member_id`. Outcome: returns `Err(ClaimVerifierProducerContractError::PlanMemberMismatch { case_index, expected_member, actual_member })`.
//! - `BRANCH-PRODUCER-ACCEPTANCE-REFUSED`: Condition: `case.plan_params.member_id() == params.declaration.member_id()` and `admit_claim_verifier_composition` returns `Err(refusal)` over `(params.declaration, case.plan_params, params.bound_signature_schemes, case.payload.input_form_descriptor(), case.key_status_expectation)`. Decision: refuses a producer-contract input whose form descriptor, key-status expectation, or bound signature-scheme collaborator set is rejected by family acceptance. Dependency: `admit_claim_verifier_composition` and `ClaimVerifierPayload::input_form_descriptor`. Outcome: returns `Err(ClaimVerifierProducerContractError::AcceptanceRefused { case_index, refusal })`.
//! - `BRANCH-PRODUCER-CALL-FAILED`: Condition: `admit_claim_verifier_composition` returns `Ok(expected_output_form)` and `call_claim_verifier` resolves to `Err(error)`. Decision: preserves `error` unchanged inside `ClaimVerifierProducerContractError::ClaimVerifier` so member-error downcasting, refusal details, single-use input recovery, and secret-free formatting remain intact (`PC-06`). Dependency: `call_claim_verifier`. Outcome: returns `Err(ClaimVerifierProducerContractError::ClaimVerifier { case_index, error })`.
//! - `BRANCH-PRODUCER-OUTPUT-FORM-MISMATCH`: Condition: `call_claim_verifier` returns `Ok(output)` and `output.output_form_descriptor() != expected_output_form`. Decision: refuses an emitted output whose closed form descriptor disagrees with the form computed by `admit_claim_verifier_composition`. Dependency: `ClaimVerifierOutput::output_form_descriptor`. Outcome: returns `Err(ClaimVerifierProducerContractError::OutputFormMismatch { case_index, expected_form: expected_output_form, actual_form })`.
//! - `BRANCH-PRODUCER-OUTPUT-CONFORMANCE-FAILED`: Condition: `output.output_form_descriptor() == expected_output_form` and per-operation cross-input/output or receipt-decode conformance fails:
//!   on `IssuedVoucher`, `proof_material_commit_receipt.form_descriptor` disagrees with the input `raw_proof_material` `SingleUseFormDescriptor` (`PC-06`), `ClaimVoucherProduct::decode_receipt` or `ClaimVoucherView::encode_unsigned_voucher_preimage` returns `Err(reason)` (`PC-03`, `X33`), or decoded voucher fields disagree with `deduplication_identity`, `proof_class`, `claim_set_root`, input `claimant_identity`/`claimant_pq_commitment`/`claimant_param_set_digest`, signing keys' `admits_issuance_at(call_timestamp_unix_seconds)` and key metadata, or `max_voucher_ttl_seconds` checked via `checked_sub` (`PC-03`, `PC-04`, `PC-07`);
//!   on `QueriedKeys`, the input carried `filter_verifier_key_id: Some(expected_key_id)` and any record in `output.keys().records()` carries `verifier_key_id != expected_key_id` (`PC-07`);
//!   on `VerifiedVoucher`, `ClaimVoucherProduct::decode_receipt` or `ClaimVoucherView::encode_unsigned_voucher_preimage` returns `Err(reason)` or decoded voucher fields disagree with `deduplication_identity`, `proof_class`, `claim_set_root`, verified key metadata, or `admits_verification_at` for verified distinct-ID key(s) at `call_timestamp_unix_seconds` (`PC-03`, `PC-07`, `X33`).
//!   Decision: fails the producer contract with the exact typed conformance error (`ProofMaterialCommitReceiptMismatch`, `VoucherDecodeFailed`, `VoucherMetadataMismatch`, or `QueriedKeysFilterMismatch`).
//!   Dependency: `ClaimVoucherProduct::decode_receipt`, `ClaimVoucherView::encode_unsigned_voucher_preimage`, `PrincipalId::decode_receipt`, `ParameterSetDigest::decode_receipt`, `VerifierKeyRecord::admits_issuance_at`, `VerifierKeyRecord::admits_verification_at`, and `VerifierKeySet::records`.
//!   Outcome: returns `Err(ProofMaterialCommitReceiptMismatch)`, `Err(VoucherDecodeFailed)`, `Err(VoucherMetadataMismatch)`, or `Err(QueriedKeysFilterMismatch)`.
//! - `BRANCH-PRODUCER-ALL-CASES-VERIFIED`: Condition: every case in `payload.cases` passes member-ID agreement, `admit_claim_verifier_composition`, `call_claim_verifier`, output-form matching, and per-operation receipt-decoder and metadata conformance (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`). Decision: completes the producer contract run over all verified cases. Dependency: `admit_claim_verifier_composition`, `call_claim_verifier`, and `ClaimVoucherProduct::decode_receipt`. Outcome: returns `Ok(ClaimVerifierProducerContractSuccessReturn { cases_verified })`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_claim_verifier_consumer_contract`):
//! - `BRANCH-CONSUMER-EMPTY-SECTION`: Condition: any of `payload.accepted_cases`, `payload.refused_form_cases`, or `payload.value_refusal_cases` is empty, checked in `ClaimVerifierConsumerContractSection::ALL` order (`Accepted`, `RefusedForm`, `ValueRefusal`). Decision: refuses an incomplete consumer-contract suite missing accepted forms, unaccepted or just-outside-bound form refusals, or malformed-encoding and invalid-value refusals. Dependency: none. Outcome: returns `Err(ClaimVerifierConsumerContractError::EmptySection { section })`.
//! - `BRANCH-CONSUMER-ACCEPTED-FAILED`: Condition: all three sections are non-empty and delegating `payload.accepted_cases` to `run_claim_verifier_producer_contract` returns `Err(err)`. Decision: propagates the accepted-case acceptance, dispatch, or output-conformance failure unchanged. Dependency: `run_claim_verifier_producer_contract`. Outcome: returns `Err(ClaimVerifierConsumerContractError::ProducerContractFailure(err))`.
//! - `BRANCH-CONSUMER-REFUSED-FORM-INVALID-OR-ADMITTED`: Condition: accepted cases pass, and for a `refused_form_cases` entry at `case_index`, `case.plan_params.member_id() != params.declaration.member_id()`, `admit_claim_verifier_composition` returns `Ok(computed_output_form)`, or `case.runtime_payload` is `Some(runtime_payload)` whose `input_form_descriptor() != case.input_form`. Decision: refuses misconfigured member IDs, unexpectedly admitted unaccepted or out-of-bounds form descriptors (`PC-03`, `PC-06`, `PC-07`, `XA-11`), or mismatched runtime payloads before calling the port. Dependency: `ClaimVerifierPlanParams::member_id`, `ClaimVerifierMemberDeclaration::member_id`, `admit_claim_verifier_composition`, and `ClaimVerifierPayload::input_form_descriptor`. Outcome: returns `Err(PlanMemberMismatch { section: RefusedForm, .. })`, `Err(RefusedFormUnexpectedlyAdmitted { case_index, computed_output_form })`, or `Err(RefusedFormRuntimePayloadFormMismatch { case_index, .. })`.
//! - `BRANCH-CONSUMER-REFUSED-FORM-RUNTIME-FAILED`: Condition: a `refused_form_cases` entry is refused by `admit_claim_verifier_composition` and supplies `Some(runtime_payload)`, and `call_claim_verifier` returns `Ok(output)`, returns `Err(error)` whose `disposition() != ClaimVerifierDisposition::ValueRefusal`, or fails to recover the exact unconsumed single-use input matching its pre-call form descriptor and `KMAC256` `keyed_digest` (`PC-06`).
//!   Decision: enforces runtime `ValueRefusal` (carrying any unexpected `ClaimVerifierError` unchanged) and intact single-use move recovery on unaccepted or out-of-bounds runtime inputs.
//!   Dependency: `call_claim_verifier`, `SingleUseWrapper::keyed_digest`, `ClaimVoucherProduct::keyed_digest`, `ClaimVerifierError::disposition`, and `ClaimVerifierError::into_unconsumed`.
//!   Outcome: returns `Err(RefusedFormUnexpectedSuccess)`, `Err(UnexpectedErrorDisposition { section: RefusedForm, case_index, expected_disposition: ClaimVerifierDisposition::ValueRefusal, error })`, or `Err(UnconsumedInputNotRecovered { section: RefusedForm, .. })`.
//! - `BRANCH-CONSUMER-VALUE-REFUSAL-INVALID-OR-NOT-ADMITTED`: Condition: prior sections pass, and for a `value_refusal_cases` entry at `case_index`, `case.plan_params.member_id() != params.declaration.member_id()` or `admit_claim_verifier_composition` returns `Err(refusal)`. Decision: requires every value-refusal case to target the declared member under an accepted form descriptor so receipt decode and runtime validation (malformed encodings, revoked keys, out-of-window vouchers, or `VoucherNonce` replays under `PC-03`, `PC-06`, `PC-07`, `X33`) are exercised. Dependency: `ClaimVerifierPlanParams::member_id`, `ClaimVerifierMemberDeclaration::member_id`, `admit_claim_verifier_composition`, and `ClaimVerifierPayload::input_form_descriptor`. Outcome: returns `Err(PlanMemberMismatch { section: ValueRefusal, .. })` or `Err(ValueRefusalAcceptanceRefused { case_index, refusal })`.
//! - `BRANCH-CONSUMER-VALUE-REFUSAL-RUNTIME-FAILED`: Condition: a `value_refusal_cases` entry is admitted by `admit_claim_verifier_composition`, and `call_claim_verifier` returns `Ok(output)`, returns `Err(error)` whose `disposition() != ClaimVerifierDisposition::ValueRefusal`, or fails to recover the exact unconsumed single-use input matching its pre-call form descriptor and `KMAC256` `keyed_digest` (`PC-06`).
//!   Decision: enforces runtime `ValueRefusal` (carrying any unexpected `ClaimVerifierError` unchanged) and intact single-use move recovery on malformed encodings and invalid values under accepted form descriptors (`PC-03`, `PC-06`, `PC-07`, `X33`).
//!   Dependency: `call_claim_verifier`, `SingleUseWrapper::keyed_digest`, `ClaimVoucherProduct::keyed_digest`, `ClaimVerifierError::disposition`, and `ClaimVerifierError::into_unconsumed`.
//!   Outcome: returns `Err(ValueRefusalUnexpectedSuccess)`, `Err(UnexpectedErrorDisposition { section: ValueRefusal, case_index, expected_disposition: ClaimVerifierDisposition::ValueRefusal, error })`, or `Err(UnconsumedInputNotRecovered { section: ValueRefusal, .. })`.
//! - `BRANCH-CONSUMER-ALL-SECTIONS-VERIFIED`: Condition: all `accepted_cases`, `refused_form_cases`, and `value_refusal_cases` satisfy every acceptance, dispatch, output-conformance, `ValueRefusal`, and single-use move-recovery invariant (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`). Decision: completes the consumer contract run and reports verified counts for all three sections. Dependency: `run_claim_verifier_producer_contract`, `admit_claim_verifier_composition`, `call_claim_verifier`, `SingleUseWrapper::keyed_digest`, and `ClaimVoucherProduct::keyed_digest`. Outcome: returns `Ok(ClaimVerifierConsumerContractSuccessReturn { accepted_cases_verified, refused_form_cases_verified, value_refusal_cases_verified })`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `ClaimVerifierProducerContractError` and `ClaimVerifierConsumerContractError` `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`: Condition: any variant of `ClaimVerifierProducerContractError` or `ClaimVerifierConsumerContractError` is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostics strictly from case indices, closed identifier `name()` spellings, and form descriptors (never formatting raw proof bytes or opaque member error text), and returns `Some` solely on wrapped error variants (`AcceptanceRefused`, `ClaimVerifier`, `VoucherDecodeFailed`, `ProducerContractFailure`, `ValueRefusalAcceptanceRefused`, `UnexpectedErrorDisposition`) and `None` on all leaf variants (`PC-06`).
//!   Dependency: `ClaimVerifierIdentifier::name`, `ClaimVerifierOperationKind::name`, `ClaimVerifierDisposition::name`, `ClaimVerifierRecoveryAction::name`, `ClaimVerifierConsumerContractSection::name`, `SingleUseFormDescriptor::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free contract-runner error diagnostics and returns `std::fmt::Result` / `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Rationale:
//! - `ClaimVerifierCallParams` holds `pub plan_params: ClaimVerifierPlanParams` with no duplicate `member_id` field because `ClaimVerifierPlanParams` already owns `member_id: ClaimVerifierIdentifier` alongside every stage plan parameter, keeping one source of truth and making identifier disagreement unrepresentable.
//! - `call_claim_verifier` enforces member lookup and delegates receipt acceptance to `IClaimVerifierPort::invoke` rather than duplicating `admit_claim_verifier_composition` at the dispatch boundary because `IClaimVerifierPort` exposes no runtime `declaration` method, member declarations are collected ahead of the fold, and every implementer checks receipt acceptance against its own declaration inside `invoke` so consumer-contract runs exercise the implementer's real receipt check.
//! - `call_claim_verifier` consumes `ClaimVerifierPayload` directly with no `Fresh`/`ResumeByKey` sum wrapper because every `claim-verifier-port` member is strictly `ClaimVerifierFinalityMode::NonIrreversible` with zero durable store custody and zero `reconcile` surface.
//! - `run_claim_verifier_consumer_contract` verifies single-use input recovery by comparing pre-call and post-call form descriptors and `KMAC256` `keyed_digest` fingerprints over borrowed `SingleUseWrapper` and `ClaimVoucherProduct` values because both wrappers are move-only (`!Clone`, `!Copy`) and `keyed_digest` hashes valid and malformed wrappers alike without exposing raw secret or private encoding bytes.

#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
#[cfg(any(test, feature = "test-support"))]
mod contract_types;
mod dispatch;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conforming_port;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_consumer_value_refusal;
#[cfg(test)]
mod test_contract_types;
#[cfg(test)]
mod test_fixtures;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_producer_conformance;
#[cfg(test)]
mod test_producer_contract;

#[cfg(any(test, feature = "test-support"))]
pub use self::contract_consumer::run_claim_verifier_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::contract_producer::run_claim_verifier_producer_contract;
pub use self::dispatch::call_claim_verifier;
pub use self::interface::{ClaimVerifierCallDeps, ClaimVerifierCallFn, ClaimVerifierCallParams};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    ClaimVerifierConsumerContractDeps, ClaimVerifierConsumerContractError,
    ClaimVerifierConsumerContractFn, ClaimVerifierConsumerContractFuture,
    ClaimVerifierConsumerContractParams, ClaimVerifierConsumerContractPayload,
    ClaimVerifierConsumerContractReturn, ClaimVerifierConsumerContractSection,
    ClaimVerifierConsumerContractSuccessReturn, ClaimVerifierConsumerRefusedFormCase,
    ClaimVerifierConsumerValueRefusalCase, ClaimVerifierProducerContractCase,
    ClaimVerifierProducerContractDeps, ClaimVerifierProducerContractError,
    ClaimVerifierProducerContractFn, ClaimVerifierProducerContractFuture,
    ClaimVerifierProducerContractParams, ClaimVerifierProducerContractPayload,
    ClaimVerifierProducerContractReturn, ClaimVerifierProducerContractSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ClaimVerifierCallDepsOverrides, ClaimVerifierCallParamsOverrides,
    ClaimVerifierConsumerContractDepsOverrides, ClaimVerifierConsumerContractParamsOverrides,
    ClaimVerifierConsumerContractPayloadOverrides,
    ClaimVerifierConsumerContractSuccessReturnOverrides,
    ClaimVerifierConsumerRefusedFormCaseOverrides, ClaimVerifierConsumerValueRefusalCaseOverrides,
    ClaimVerifierProducerContractCaseOverrides, ClaimVerifierProducerContractDepsOverrides,
    ClaimVerifierProducerContractParamsOverrides, ClaimVerifierProducerContractPayloadOverrides,
    ClaimVerifierProducerContractSuccessReturnOverrides, build_claim_verifier_call_deps,
    build_claim_verifier_call_params, build_claim_verifier_consumer_contract_deps,
    build_claim_verifier_consumer_contract_params, build_claim_verifier_consumer_contract_payload,
    build_claim_verifier_consumer_contract_success_return,
    build_claim_verifier_consumer_refused_form_case,
    build_claim_verifier_consumer_value_refusal_case, build_claim_verifier_producer_contract_case,
    build_claim_verifier_producer_contract_deps, build_claim_verifier_producer_contract_params,
    build_claim_verifier_producer_contract_payload,
    build_claim_verifier_producer_contract_success_return, mock_call_claim_verifier,
    mock_run_claim_verifier_consumer_contract, mock_run_claim_verifier_producer_contract,
};
