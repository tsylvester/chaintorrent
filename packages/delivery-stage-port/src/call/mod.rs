//! Single `delivery-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus `test-support` producer and consumer contract runners (`CD-01` to `CD-06`, `CD-08`).
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port call folder owns the sole production entrypoint (`call_delivery_stage`) into the write-path irreversible `delivery-stage-port` application stage family alongside its collaborator map (`DeliveryStageCallDeps`), its call parameters (`DeliveryStageCallParams`), and the `#[cfg(any(test, feature = "test-support"))]` reusable producer-contract and consumer-contract runners (`run_delivery_stage_producer_contract` and `run_delivery_stage_consumer_contract`, supported by the private borrow-only input-form extractor `extract_delivery_stage_input_forms`).
//! Callers never receive a concrete implementation, adapter, or callback: every write-path delivery invocation enters `call_delivery_stage` over dynamically dispatchable `Box<dyn IDeliveryStagePort>` handles keyed by closed `DeliveryStageIdentifier` (`SettlementDelivery`), returns `DeliveryStageOutput` or concrete-independent `DeliveryStageError` directly inside `DeliveryStageCallFuture` with zero per-function return wrapper, instruments every call and outcome directly through the workspace `tracing` facade without formatting raw secret bytes, and preserves move-only single-use input recovery across pre-dispatch and member refusals.
//! Because `delivery-stage-port` is an in-process application stage family whose outside-service boundaries live behind inner ports and whose lapsed-lease reconciliation lives in its sibling reconciliation folder, this folder declares zero `port_substitute`, zero `reconcile` dependency, zero `Arc` or `Rc` handles, zero production `Default` implementations, zero concrete-specific variants, and zero shared prefix or suffix across any closed enum's variants.
//!
//! Requirements:
//! - `CD-01@v2`
//! - `CD-02@v2`
//! - `CD-03@v2`
//! - `CD-04@v2`
//! - `CD-05@v2`
//! - `CD-06@v2`
//! - `CD-08@v2`
//!
//! Coupled: `crate::reconcile`
//!
//! Architectural surface — production family call entrypoint (zero concrete, adapter, algebraic, or vendor types; zero `Arc` or `Rc` handles; zero production `Default` implementations; zero per-function return wrappers):
//! - `DeliveryStageCallDeps` (`Send + Sync`, custom secret-free `std::fmt::Debug` listing solely the sorted `DeliveryStageIdentifier::name` keys present in `members`, zero `Clone`/`Copy`/`Default`):
//!   - Holds `pub members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>>` over [`crate::declaration`] and [`crate::port`], containing solely the port trait objects `call_delivery_stage` dispatches into with zero logger, metrics, declaration, or unused collaborator handles.
//!   - Rationale: keying `Box<dyn IDeliveryStagePort>` by totally ordered `DeliveryStageIdentifier` in a `BTreeMap` provides deterministic dispatch without hash-order nondeterminism or shared-ownership `Arc`/`Rc` handles, matching [`crate::port`].
//! - `DeliveryStageCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, plain `pub` fields, zero production `Default`):
//!   - Holds `pub identifier: DeliveryStageIdentifier` (selected delivery-stage member identifier from [`crate::declaration`]) and `pub port_params: DeliveryStagePortParams` (validated fixed-plan port parameters from [`crate::port`]).
//!   - Rationale: carrying `identifier` outside `DeliveryStagePortParams` lets `call_delivery_stage` dispatch without branching on `DeliveryStageIdentifier` variants so adding a further concrete member changes neither `IDeliveryStagePort` nor `delivery-stage-port/call`, while keeping pre-fold DAG ordering flags out of runtime port calls.
//! - Direct two-arm return, heap-allocated `Send` future, function-type alias, and sole exported production function:
//!   - `pub type DeliveryStageCallReturn = DeliveryStagePortReturn;` (`Result<DeliveryStageOutput, DeliveryStageError>` over [`crate::port`] and [`crate::error`]).
//!   - `pub type DeliveryStageCallFuture<'a> = DeliveryStagePortFuture<'a>;` (`Pin<Box<dyn Future<Output = DeliveryStageCallReturn> + Send + 'a>>` from [`crate::port`]).
//!   - `pub type DeliveryStageCallFn = for<'a> fn(&'a DeliveryStageCallDeps, DeliveryStageCallParams, DeliveryStagePortPayload) -> DeliveryStageCallFuture<'a>;`
//!   - `pub fn call_delivery_stage<'a>(deps: &'a DeliveryStageCallDeps, params: DeliveryStageCallParams, payload: DeliveryStagePortPayload) -> DeliveryStageCallFuture<'a>`:
//!     - Consumes move-only `DeliveryStagePortPayload` from [`crate::port`] carrying `ExecutionStageIdempotencyKey`, optional `FencingToken`, optional `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`], and `DeliveryStageInvocationEnvelope` (`Fresh(DeliveryStageFreshInput)` or `ResumeByKey(DeliveryStageResumeByKeyRequest)`).
//!     - Performs member lookup (`UnselectedIdentifier` pre-effect refusal), envelope/operation/claim-lineage-mode parity verification (`ReceiptFormRefusal`), and execution-scope/finality parity verification (`ReceiptFormRefusal`), returning every moved single-use input intact inside `DeliveryStageRecoveredInputs` on every pre-dispatch refusal without touching raw secret bytes.
//!     - Delegates admitted calls directly to `IDeliveryStagePort::invoke(params.port_params, payload)` and returns `Ok(output)` or `Err(error)` unchanged without mutating post-effect outcomes, discarding opaque member sources, or fabricating a pre-effect disposition after an irreversible port call.
//!     - Rationale: `call_delivery_stage` enforces dispatch membership, envelope/operation/mode parity, and execution-scope/finality parity at the family entry while leaving per-slot receipt acceptance (including `CD-08` entitlement-scope grant checks and `LC-11` ownership guards) to `IDeliveryStagePort::invoke`, because `IDeliveryStagePort` exposes no runtime declaration method and consumer-contract runs must exercise each concrete member's real receipt check.
//! - Direct `tracing` instrumentation and async cancel safety:
//!   - Every `call_delivery_stage` invocation runs inside `tracing::info_span!("delivery_stage_call", ...)` carrying non-secret run-key metadata (`execution_scope_kind = payload.idempotency_key.execution_scope_kind().name()`, `correlation_id` rendered as lowercase hex from `payload.idempotency_key.correlation_id()`, `issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis()`, `has_fencing_token`, and optional `fencing_token_sequence`), stage identifier metadata (`stage_identity_digest` rendered as lowercase hex from `payload.idempotency_key.stage_identity_digest()`, `operation_kind`, `envelope_kind` `"fresh"` or `"resume_by_key"`, `finality_mode`, `chain_forms`, and optional `verifier_form`), and member identifier (`member_id = params.identifier.name()`).
//!   - Enters the span synchronously per `Future::poll` via a lightweight polling wrapper holding zero `tracing::span::Entered` guards and zero lock guards across any `.await` point, so dropping the returned `DeliveryStageCallFuture` cancels cleanly without leaking guards or blocking executor threads.
//!   - Records `duration_micros`, the call's elapsed time by `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` converted with `u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)`, and `0_u64` on `wasm32` (zero bare casts; strictly for observability telemetry, never influencing any branch decision, domain value, or error payload).
//!   - Emits a secret-free structured outcome event inside that span carrying `duration_micros`, `member_id`, `operation_kind`, `envelope_kind`, and either `outcome = "ok"` with closed `output_kind` spelling and non-secret `observed_tier` where present (never logging raw secret bytes or `HandedOverIssuanceSecret` encodings), or `outcome = "err"` with `disposition`, `failed_capability`, `recovery_action`, optional `refusal_kind`, closed refusal-detail identifiers/form descriptors (`expected_slot`, `rejected_form`, `credential_form`, `unselected_identifier`, `observed_fact_kind`, `claimed_output_slot`), `has_member_source`, and `has_unconsumed_inputs` (never formatting raw secret bytes or opaque concrete member error text).
//!   - On a member-source error the outcome event records `cause_kind` as the closed identifier `"member_source"`, records no `refusal_kind` or refusal-detail field, and never emits the source's own `Display` text.
//!   - `call_delivery_stage` governs no deadline, retry, bound, or lapsed lease of its own, and no `DeliveryStageRefusalDetail` variant reports a reached bound, so it emits no setting-named event.
//!   - `#[cfg(test)]` verification of `"delivery_stage_call"` `INFO` spans and `"delivery_stage_call_completed"` / `"delivery_stage_call_failed"` outcome events runs exclusively through `telemetry_capture::capture::arm` (target `"delivery_stage_port::call"`, bounded `max_records`), with zero local subscriber, `with_default`, or harness.
//!
//! Architectural surface — `#[cfg(any(test, feature = "test-support"))]` reusable producer-contract and consumer-contract runners, builders, and function mocks (exercising concrete `IDeliveryStagePort` implementations exclusively through `call_delivery_stage` and `admit_delivery_stage_composition`, with zero producer-consumer stage pairs and zero `port_substitute`):
//! - Closed contract section and output-defect identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero shared prefix or suffix across variants, each exposing `pub const ALL: [Self; N]` in strictly ascending derived `Ord` order and total lowercase snake-case `pub const fn name(self) -> &'static str`):
//!   - `DeliveryStageContractSection`: `Accepted` (`"accepted"`), `BoundAdmitted` (`"bound_admitted"`), `RefusedForm` (`"refused_form"`), and `ValueRefusal` (`"value_refusal"`).
//!   - `DeliveryStageOutputDefect` (output-arm, receipt-decoder, commit-receipt, outcome-envelope, saga-hook, and diagnostic-hygiene variants):
//!     - Core delivery and settlement variants: `OutputArmMismatch` (`"output_arm_mismatch"`), `EnvelopeReceiptInvalid` (`"envelope_receipt_invalid"`), `StatementReceiptInvalid` (`"statement_receipt_invalid"`), `ProofReceiptInvalid` (`"proof_receipt_invalid"`), `IntervalReceiptInvalid` (`"interval_receipt_invalid"`), `PaymentAssetMismatch` (`"payment_asset_mismatch"`), `SettlementTierBelowMinimum` (`"settlement_tier_below_minimum"`), and `PqAnchorReceiptInvalid` (`"pq_anchor_receipt_invalid"`).
//!     - Single-use, archive, claim-lineage, saga, and hygiene variants: `CommitReceiptsMismatch` (`"commit_receipts_mismatch"`), `ArchiveChannelMismatch` (`"archive_channel_mismatch"`), `SidecarRootReceiptInvalid` (`"sidecar_root_receipt_invalid"`), `HandedOverSecretReceiptInvalid` (`"handed_over_secret_receipt_invalid"`), `RetiredParameterSetReceiptInvalid` (`"retired_parameter_set_receipt_invalid"`), `OutcomeEnvelopeNonConformant` (`"outcome_envelope_non_conformant"`), `SagaHookReceiptMismatch` (`"saga_hook_receipt_mismatch"`), and `DiagnosticSecretLeak` (`"diagnostic_secret_leak"`).
//! - Shared contract collaborator struct `DeliveryStageContractDeps<'a>` (custom secret-free `std::fmt::Debug` delegating to `DeliveryStageCallDeps::fmt`, zero `Clone`/`Copy`/`Default`):
//!   - Holds `pub call_deps: &'a DeliveryStageCallDeps` (sole collaborator handle invoked by both contract runners; declaration metadata stays in `params`).
//! - Reusable four-slot producer-contract types and runner (`run_delivery_stage_producer_contract`):
//!   - `DeliveryStageProducerCase` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Default`): `{ pub plan_params: DeliveryStagePlanParams, pub port_params: DeliveryStagePortParams, pub payload: DeliveryStagePortPayload }` supporting both `Fresh` delivery cases and `ResumeByKey` primary-resume, `SagaFinalizer`, and `SagaCompensation` cases.
//!   - `DeliveryStageProducerContractParams<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero `Default`): `{ pub declaration: &'a DeliveryStageMemberDeclaration }` (projecting `declaration.member_id()` directly into `call_delivery_stage` rather than duplicating `DeliveryStageIdentifier` onto params while `DeliveryStageIdentifier` carries one variant).
//!   - `DeliveryStageProducerContractPayload` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Default`): `{ pub cases: Vec<DeliveryStageProducerCase> }`.
//!   - `DeliveryStageProducerContractSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero `Default`): `{ pub cases_verified: usize, pub fresh_cases_verified: usize, pub resume_cases_verified: usize, pub verified_forms: BTreeSet<DeliveryStageFormDescriptor>, pub verified_operations: BTreeSet<DeliveryStageOperationKind> }`.
//!   - Named aliases and entrypoint:
//!     - `pub type DeliveryStageProducerContractReturn = Result<DeliveryStageProducerContractSuccessReturn, DeliveryStageContractError>;`
//!     - `pub type DeliveryStageProducerContractFuture<'a> = Pin<Box<dyn Future<Output = DeliveryStageProducerContractReturn> + Send + 'a>>;`
//!     - `pub type DeliveryStageProducerContractFn = for<'a> fn(&'a DeliveryStageContractDeps<'a>, DeliveryStageProducerContractParams<'a>, DeliveryStageProducerContractPayload) -> DeliveryStageProducerContractFuture<'a>;`
//!     - `pub fn run_delivery_stage_producer_contract<'a>(deps: &'a DeliveryStageContractDeps<'a>, params: DeliveryStageProducerContractParams<'a>, payload: DeliveryStageProducerContractPayload) -> DeliveryStageProducerContractFuture<'a>`
//! - Reusable four-slot consumer-contract types and runner (`run_delivery_stage_consumer_contract`):
//!   - `DeliveryStageConsumerRefusedFormCase` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Default`): `{ pub plan_params: DeliveryStagePlanParams, pub input_forms: DeliveryStageInputForms, pub port_params: Option<DeliveryStagePortParams>, pub runtime_payload: Option<DeliveryStagePortPayload>, pub expect_entitlement_scope_grant_refusal: bool }`.
//!   - `DeliveryStageConsumerValueRefusalCase` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Default`): `{ pub plan_params: DeliveryStagePlanParams, pub port_params: DeliveryStagePortParams, pub payload: DeliveryStagePortPayload }` carrying `Fresh` malformed-encoding samples from owning `protocol-products` `arb_malformed_*` generators or invalid runtime values under accepted form descriptors.
//!   - `DeliveryStageConsumerContractParams<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero `Default`): `{ pub declaration: &'a DeliveryStageMemberDeclaration }`.
//!   - `DeliveryStageConsumerContractPayload` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Default`): `{ pub accepted_cases: Vec<DeliveryStageProducerCase>, pub bound_admitted_cases: Vec<DeliveryStageProducerCase>, pub refused_form_cases: Vec<DeliveryStageConsumerRefusedFormCase>, pub value_refusal_cases: Vec<DeliveryStageConsumerValueRefusalCase> }`.
//!   - `DeliveryStageConsumerContractSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero `Default`): `{ pub accepted_cases_verified: usize, pub bound_admitted_cases_verified: usize, pub refused_form_cases_verified: usize, pub runtime_refused_form_cases_verified: usize, pub value_refusal_cases_verified: usize, pub single_use_recoveries_verified: usize, pub verified_forms: BTreeSet<DeliveryStageFormDescriptor>, pub verified_operations: BTreeSet<DeliveryStageOperationKind> }`.
//!   - Named aliases and entrypoint:
//!     - `pub type DeliveryStageConsumerContractReturn = Result<DeliveryStageConsumerContractSuccessReturn, DeliveryStageContractError>;`
//!     - `pub type DeliveryStageConsumerContractFuture<'a> = Pin<Box<dyn Future<Output = DeliveryStageConsumerContractReturn> + Send + 'a>>;`
//!     - `pub type DeliveryStageConsumerContractFn = for<'a> fn(&'a DeliveryStageContractDeps<'a>, DeliveryStageConsumerContractParams<'a>, DeliveryStageConsumerContractPayload) -> DeliveryStageConsumerContractFuture<'a>;`
//!     - `pub fn run_delivery_stage_consumer_contract<'a>(deps: &'a DeliveryStageContractDeps<'a>, params: DeliveryStageConsumerContractParams<'a>, payload: DeliveryStageConsumerContractPayload) -> DeliveryStageConsumerContractFuture<'a>`
//! - Uniquely owned move-only secret-free contract error `DeliveryStageContractError` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc` handles, zero shared prefix or suffix across variants, boxing `DeliveryStageCompositionRefusal`, `DeliveryStageOutputForms`, and `DeliveryStageError` so `Result` returns stay compact):
//!   - Suite, registration, alignment, and coverage variants: `EmptySection { section: DeliveryStageContractSection }`, `UnregisteredMember { identifier: DeliveryStageIdentifier }`, `PortPlanParamsMismatch { section: DeliveryStageContractSection, case_index: usize }`, `MissingDeclaredFormCoverage { missing_form: DeliveryStageFormDescriptor }`, and `MissingEntitlementScopeGrantRefusalCoverage` (`CD-08`).
//!   - Producer and bound-admitted variants: `ProducerAcceptanceRefused { case_index: usize, refusal: Box<DeliveryStageCompositionRefusal> }`, `ProducerCallFailed { case_index: usize, error: Box<DeliveryStageError> }`, `ProducerOutputDefect { case_index: usize, defect: DeliveryStageOutputDefect }`, `BoundAdmittedAcceptanceRefused { case_index: usize, refusal: Box<DeliveryStageCompositionRefusal> }`, `BoundAdmittedCallFailed { case_index: usize, error: Box<DeliveryStageError> }`, and `BoundAdmittedOutputDefect { case_index: usize, defect: DeliveryStageOutputDefect }`.
//!   - Refused-form, value-refusal, recovery, and diagnostic-hygiene variants: `RefusedFormUnexpectedlyAdmitted { case_index: usize, output_forms: Box<DeliveryStageOutputForms> }`, `RefusedFormPayloadMismatch { case_index: usize }`, `RefusedFormCallSucceeded { case_index: usize }`, `ValueRefusalAcceptanceRefused { case_index: usize, refusal: Box<DeliveryStageCompositionRefusal> }`, `ValueRefusalCallSucceeded { case_index: usize }`, `UnexpectedErrorDisposition { section: DeliveryStageContractSection, case_index: usize, expected_disposition: DeliveryStageDisposition, error: Box<DeliveryStageError> }`, `UnexpectedRefusalDetail { section: DeliveryStageContractSection, case_index: usize, error: Box<DeliveryStageError> }`, `SingleUseRecoveryMismatch { section: DeliveryStageContractSection, case_index: usize }`, and `ErrorDiagnosticSecretLeak { section: DeliveryStageContractSection, case_index: usize }`.
//! - Private `#[cfg(any(test, feature = "test-support"))]` helpers keeping `call_delivery_stage` the sole exported production function:
//!   - `extract_delivery_stage_input_forms(fresh_input: &DeliveryStageFreshInput) -> DeliveryStageInputForms`: borrows every wrapped product inside `fresh_input` without consuming move-only single-use wrappers or reading raw secret bytes, projecting exact `DeliveryStageInputSlotForm` entries into canonical `BTreeMap<DeliveryStageInputSlot, DeliveryStageInputSlotForm>` order (using `MerkleRootProduct::form` for `SidecarMerkleRoot` and `form_descriptor` across all other `protocol-products` wrappers).
//!   - Single-use recovery snapshotting via `KMAC256` `keyed_digest`: before moving any `Fresh` payload into `call_delivery_stage` during `RefusedForm` or `ValueRefusal` consumer probes, snapshots `(DeliveryStageRecoveredInputForms, BTreeMap<DeliveryStageInputSlot, KeyedDigest>)` over borrowed `IssuanceSecretProduct`, `SingleUseCredentialProduct`, `ReissueWitnessProduct`, `WrapCoinsProduct`, `SignedIntentProduct`, and `ClaimVoucherProduct` using a fixed non-empty test-support digest key and context; after `Err(error)`, extracts `error.into_unconsumed_inputs()` and verifies identical `DeliveryStageRecoveredInputForms` and identical `64`-byte `KeyedDigest` per single-use slot without cloning move-only wrappers or exposing raw secret bytes.
//! - Owned-object `<Type>Overrides` (`#[derive(Default)]`, using `Option<Option<T>>` for nullable fields and taking handed borrows as leading builder parameters ahead of `overrides`) and `build_<type>` builders plus exact-signature function mocks:
//!   - Production builders and mock: `DeliveryStageCallDepsOverrides` (`pub members: Option<BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>>>`, defaulting to `BTreeMap::new()`), `build_delivery_stage_call_deps`, `DeliveryStageCallParamsOverrides`, `build_delivery_stage_call_params`, and `mock_call_delivery_stage` (`DeliveryStageCallFn`, zero extra parameters, returning `Ok(DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(Default::default()))))`).
//!   - Producer-contract builders and mock: `DeliveryStageContractDepsOverrides` + `build_delivery_stage_contract_deps<'a>(call_deps: &'a DeliveryStageCallDeps, overrides: DeliveryStageContractDepsOverrides) -> DeliveryStageContractDeps<'a>`, `DeliveryStageProducerCaseOverrides` + `build_delivery_stage_producer_case`, `DeliveryStageProducerContractParamsOverrides` + `build_delivery_stage_producer_contract_params<'a>(declaration: &'a DeliveryStageMemberDeclaration, overrides: DeliveryStageProducerContractParamsOverrides) -> DeliveryStageProducerContractParams<'a>`, `DeliveryStageProducerContractPayloadOverrides` + `build_delivery_stage_producer_contract_payload`, `DeliveryStageProducerContractSuccessReturnOverrides` + `build_delivery_stage_producer_contract_success_return`, and `mock_run_delivery_stage_producer_contract` (`DeliveryStageProducerContractFn`).
//!   - Consumer-contract builders and mock: `DeliveryStageConsumerRefusedFormCaseOverrides` + `build_delivery_stage_consumer_refused_form_case`, `DeliveryStageConsumerValueRefusalCaseOverrides` + `build_delivery_stage_consumer_value_refusal_case`, `DeliveryStageConsumerContractParamsOverrides` + `build_delivery_stage_consumer_contract_params<'a>(declaration: &'a DeliveryStageMemberDeclaration, overrides: DeliveryStageConsumerContractParamsOverrides) -> DeliveryStageConsumerContractParams<'a>`, `DeliveryStageConsumerContractPayloadOverrides` + `build_delivery_stage_consumer_contract_payload`, `DeliveryStageConsumerContractSuccessReturnOverrides` + `build_delivery_stage_consumer_contract_success_return`, and `mock_run_delivery_stage_consumer_contract` (`DeliveryStageConsumerContractFn`), with zero enum builders on `DeliveryStageContractSection`, `DeliveryStageOutputDefect`, or `DeliveryStageContractError`.
//!
//! Branches (`DeliveryStageCallDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CALL-DEPS-DEBUG-KEYS-ONLY`: Condition: `DeliveryStageCallDeps` is formatted via `std::fmt::Debug`.
//!   Decision: writes struct diagnostic output listing solely the sorted `DeliveryStageIdentifier::name` spellings of registered keys in `self.members`, exposing zero concrete port internals or secret material.
//!   Dependency: `BTreeMap::keys`, `DeliveryStageIdentifier::name`, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free collaborator-key diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`call_delivery_stage`; every branch's `"delivery_stage_call"` span and its one in-span outcome event are verified under `#[cfg(test)]` exclusively through `telemetry_capture::capture::arm`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.members.get(&params.identifier)` returns `None`.
//!   Decision: refuses dispatch ahead of any member invocation inside the `delivery_stage_call` `tracing` span carrying run key, stage identifier, and member identifier, moves any carried single-use products out of `payload.envelope` (`None` on `ResumeByKey` and `ArchiveEnvelopePickup`; exact moved single-use wrappers on `Fresh` `Mint`, `ResaleTransfer`, `AssetScopeGrant`, and all four `ClaimLineage` modes) into `DeliveryStageRecoveredInputs`, constructs `DeliveryStageError::from_unselected_identifier(UnselectedIdentifierErrorParams { operation_kind: params.port_params.selected_form.operation_kind(), identifier: params.identifier, unconsumed_inputs })`, and emits a secret-free structured error event carrying monotonic `duration_micros`, disposition `PreEffectFailure`, capability `StageDispatch`, recovery action `SelectDeclaredStageMember`, refusal kind `UnselectedIdentifier`, `has_member_source = false`, and `has_unconsumed_inputs` (`CD-01` to `CD-06`, `CD-08`).
//!   Dependency: `BTreeMap::get`, `DeliveryStageFormDescriptor::operation_kind`, `DeliveryStageRecoveredInputs::from_params`, `DeliveryStageError::from_unselected_identifier`, `std::time::Instant::now`, and `tracing`.
//!   Outcome: returns `DeliveryStageCallFuture<'a>` resolving directly to `Err(DeliveryStageError)` (`PreEffectFailure`, `UnselectedIdentifier { identifier: params.identifier }`) with every unconsumed single-use input intact by move.
//! - `BRANCH-CALL-ENVELOPE-OPERATION-MISMATCH@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(_)`, and `payload.envelope` disagrees with `params.port_params.selected_form` (`Fresh` operation arm disagrees with `selected_form.operation_kind()`, `Fresh(ClaimLineage(claim_input))` mode disagrees with `claim_form.lineage_mode()`, or `ResumeByKey(resume_req)` carries `resume_req.operation_kind != selected_form.operation_kind()`).
//!   Decision: refuses cross-operation and cross-lineage-mode invocations fail-closed ahead of `IDeliveryStagePort::invoke` inside the `delivery_stage_call` span, moves all carried single-use inputs into `DeliveryStageRecoveredInputs`, constructs `DeliveryStageError::from_receipt_form_refusal(ReceiptFormRefusalErrorParams { operation_kind: params.port_params.selected_form.operation_kind(), expected_slot, rejected_form: None, unconsumed_inputs })` (where `expected_slot` is `DeliveryStatement` on `Mint`/`ResaleTransfer`/`AssetScopeGrant`/`ClaimLineage(VoluntaryReplacement)`, `ParameterSet` on `ArchiveEnvelopePickup`, and `ClaimVoucher` on `ClaimLineage(SidecarAddition | IssuanceSecretHandover | ParameterSetRetirement)`), and emits a secret-free structured error event carrying `duration_micros`, disposition `ValueRefusal`, capability `ReceiptAcceptance`, recovery action `AlignAcceptedFormAndRetry`, and refusal kind `ReceiptForm` (`CD-01` to `CD-06`, `CD-08`).
//!   Dependency: `DeliveryStageFormDescriptor::operation_kind`, `DeliveryStageRecoveredInputs::from_params`, `DeliveryStageError::from_receipt_form_refusal`, `std::time::Instant::now`, and `tracing`.
//!   Outcome: returns `DeliveryStageCallFuture<'a>` resolving directly to `Err(DeliveryStageError)` (`ValueRefusal`, `ReceiptFormRefusal`) with every unconsumed single-use input intact by move.
//! - `BRANCH-CALL-EXECUTION-SCOPE-REFUSAL@v2`: Condition: member is registered, `payload.envelope` matches `params.port_params.selected_form`, and `payload.idempotency_key.execution_scope_kind()` is disallowed for `(payload.envelope, params.port_params.finality)`: on `Fresh(_)`, `execution_scope_kind != params.port_params.finality.execution_scope_kind()`; on `ResumeByKey(_)`, `execution_scope_kind != params.port_params.finality.execution_scope_kind()` and either `!params.port_params.finality.finality_mode().requires_finalizer_and_compensation()` or `execution_scope_kind` is neither `ExecutionIdempotencyScopeKind::SagaFinalizer` nor `ExecutionIdempotencyScopeKind::SagaCompensation`.
//!   Decision: refuses disallowed primary or child-hook execution scopes ahead of `IDeliveryStagePort::invoke` inside the `delivery_stage_call` span, moves all carried single-use inputs into `DeliveryStageRecoveredInputs`, constructs `DeliveryStageError::from_receipt_form_refusal(ReceiptFormRefusalErrorParams { operation_kind, expected_slot, rejected_form: None, unconsumed_inputs })`, and emits a secret-free structured error event carrying `duration_micros`, disposition `ValueRefusal`, capability `ReceiptAcceptance`, recovery action `AlignAcceptedFormAndRetry`, and refusal kind `ReceiptForm` (`CD-01` to `CD-06`, `CD-08`).
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind`, `DeliveryStageFinalityDeclaration::execution_scope_kind`, `DeliveryStageFinalityDeclaration::finality_mode`, `DeliveryStageFinalityMode::requires_finalizer_and_compensation`, `DeliveryStageRecoveredInputs::from_params`, `DeliveryStageError::from_receipt_form_refusal`, `std::time::Instant::now`, and `tracing`.
//!   Outcome: returns `DeliveryStageCallFuture<'a>` resolving directly to `Err(DeliveryStageError)` (`ValueRefusal`, `ReceiptFormRefusal`) with every unconsumed single-use input intact by move.
//! - `BRANCH-CALL-MEMBER-SUCCESS@v2`: Condition: member is registered, envelope and execution-scope checks pass, and `member.invoke(params.port_params, payload)` resolves to `Ok(output)`.
//!   Decision: polls the member future inside the `delivery_stage_call` `tracing` span entered per poll without holding any span guard or lock guard across `.await`, records monotonic `duration_micros`, emits a secret-free structured outcome event naming `member_id`, `operation_kind`, `envelope_kind`, closed `output_kind` spelling, and non-secret `observed_tier` where present without reading or formatting raw secret bytes (`CD-01` to `CD-06`, `CD-08`), and returns `Ok(output)` unchanged.
//!   Dependency: `IDeliveryStagePort::invoke`, `SettlementTierIdentifier::name`, `std::time::Instant::now`, and `tracing`.
//!   Outcome: returns `DeliveryStageCallFuture<'a>` resolving directly to `Ok(output)` with zero per-function return wrapper.
//! - `BRANCH-CALL-MEMBER-ERROR@v2`: Condition: member is registered, envelope and execution-scope checks pass, and `member.invoke(params.port_params, payload)` resolves to `Err(error)`.
//!   Decision: emits a secret-free structured error outcome event inside the `delivery_stage_call` `tracing` span recording monotonic `duration_micros`, `member_id`, `operation_kind`, `disposition`, `failed_capability`, `recovery_action`, optional `refusal_kind` and closed refusal-detail identifiers/form descriptors (never formatting raw secret bytes or opaque member error text), `has_member_source`, `has_unconsumed_inputs`, and, on a member-source error, `cause_kind` `"member_source"`, and forwards `Err(error)` unchanged preserving `DeliveryStageDisposition`, uniquely owned opaque `member_source` for reference downcasting, closed `DeliveryStageRefusalDetail`, and any moved `DeliveryStageRecoveredInputs` (`CD-01` to `CD-06`, `CD-08`).
//!   Dependency: `IDeliveryStagePort::invoke`, `DeliveryStageError` accessors, `std::time::Instant::now`, and `tracing`.
//!   Outcome: returns `DeliveryStageCallFuture<'a>` resolving directly to `Err(error)` unchanged.
//!
//! Branches (`extract_delivery_stage_input_forms`, private `#[cfg(any(test, feature = "test-support"))]` helper):
//! - `BRANCH-EXTRACT-INPUT-FORMS-MINT`: Condition: `fresh_input` is `DeliveryStageFreshInput::Mint(input)`.
//!   Decision: borrows every product wrapper inside `MintDeliveryInput` without consuming move-only single-use wrappers or reading raw secret bytes and inserts `DeploymentHashCard`, `ParameterSet`, `IssuanceSecret` (`CustodyProtected`, `SecretMaterialKind::IssuanceSecret`), `ReissueWitness` (`MemoryOnly`, `ProtocolWitness`), `RecipientEnvelopeKey`, `WrapCoins` (`MemoryOnly`, `wrap_coins.form_descriptor().secret_material_kind()`), `DeliveryStatement`, `SignedIntent` (`Unscoped`, `Public`, `IntentCounter`), plus `PaymentAsset` when `input.payment_asset` is `Some` (`CD-01`).
//!   Dependency: product `form_descriptor` accessors across [`protocol_products::compatibility_suite`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::deployment_identity`].
//!   Outcome: returns `DeliveryStageInputForms` in canonical ascending `DeliveryStageInputSlot` order.
//! - `BRANCH-EXTRACT-INPUT-FORMS-RESALE`: Condition: `fresh_input` is `DeliveryStageFreshInput::ResaleTransfer(input)`.
//!   Decision: borrows every product wrapper inside `ResaleTransferInput` without consuming single-use wrappers and inserts `ParameterSet`, `HolderCredential` (`MemoryOnly`, `DecryptedCredential`), `ReissueWitness`, `RecipientEnvelopeKey`, `WrapCoins`, `DeliveryStatement`, `SignedIntent`, `TargetInterval`, plus `AuthorEnvelopeKey` and `PreviousEnvelope` when `input.chained_envelope` is `Some` and `PaymentAsset` when `input.payment_asset` is `Some`, with zero `IssuanceSecret` (`CD-02`).
//!   Dependency: product `form_descriptor` accessors across `protocol_products`.
//!   Outcome: returns `DeliveryStageInputForms` in canonical ascending `DeliveryStageInputSlot` order.
//! - `BRANCH-EXTRACT-INPUT-FORMS-GRANT`: Condition: `fresh_input` is `DeliveryStageFreshInput::AssetScopeGrant(input)`.
//!   Decision: borrows every product wrapper inside `AssetScopeGrantInput` without consuming single-use wrappers and inserts `DeploymentHashCard`, `ParameterSet`, `HolderCredential`, `ReissueWitness`, `RecipientEnvelopeKey`, `WrapCoins`, `DeliveryStatement`, `SignedIntent`, plus `AuthorEnvelopeKey` and `PreviousEnvelope` when `input.chained_envelope` is `Some`, with zero `IssuanceSecret` and zero `PaymentAsset` (`CD-05`, `CD-08`).
//!   Dependency: product `form_descriptor` accessors across `protocol_products`.
//!   Outcome: returns `DeliveryStageInputForms` in canonical ascending `DeliveryStageInputSlot` order.
//! - `BRANCH-EXTRACT-INPUT-FORMS-ARCHIVE`: Condition: `fresh_input` is `DeliveryStageFreshInput::ArchiveEnvelopePickup(input)`.
//!   Decision: borrows `input.parameter_set` and `input.target_interval` and inserts `ParameterSet` and `TargetInterval` with zero single-use slots (`CD-04`).
//!   Dependency: `ParameterSetProduct::form_descriptor` and `IntervalIndex::form_descriptor`.
//!   Outcome: returns `DeliveryStageInputForms` containing `{ParameterSet, TargetInterval}`.
//! - `BRANCH-EXTRACT-INPUT-FORMS-CLAIM-LINEAGE`: Condition: `fresh_input` is `DeliveryStageFreshInput::ClaimLineage(claim_input)`.
//!   Decision: exhaustive `match` over `ClaimLineageInput` (`SidecarAddition`, `IssuanceSecretHandover`, `VoluntaryReplacement`, `ParameterSetRetirement`) borrows every wrapped product without consuming single-use wrappers, calling `MerkleRootProduct::form` on `SidecarMerkleRoot` and `form_descriptor` on all other products (`CD-06`, `CD-08`).
//!   Dependency: `MerkleRootProduct::form` from [`protocol_products::merkle_commitment`] and product `form_descriptor` accessors across `protocol_products`.
//!   Outcome: returns `DeliveryStageInputForms` in canonical ascending `DeliveryStageInputSlot` order.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `DeliveryStageContractSection`, `DeliveryStageOutputDefect`, `DeliveryStageContractDeps::fmt`, and `DeliveryStageContractError`):
//! - `BRANCH-CONTRACT-CLOSED-SET-ORDER-AND-SPELLING`: Condition: `ALL`, derived `Ord`, and `name(self)` are inspected on `DeliveryStageContractSection` and `DeliveryStageOutputDefect`, and `DeliveryStageContractDeps` is formatted via `std::fmt::Debug`.
//!   Decision: derived `Ord` ranks `ALL` in strictly ascending order matching `BTreeSet` iteration, exhaustive `match` in `name(self)` returns each variant's distinct lowercase snake-case `&'static str` spelling, and `DeliveryStageContractDeps::fmt` delegates to `DeliveryStageCallDeps::fmt` rendering keys alone.
//!   Dependency: `Ord::cmp` and `DeliveryStageCallDeps::fmt`.
//!   Outcome: `ALL` and `BTreeSet` orders agree identically, `name(self)` returns the exact static spelling, and `Debug` writes secret-free key-only output.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`: Condition: any `DeliveryStageContractError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostics strictly from closed identifier `.name()` spellings and case indices (never reading raw secret bytes or opaque member error text), and returns `Some` from `source()` solely on wrapped refusal/error variants (`ProducerAcceptanceRefused`, `ProducerCallFailed`, `BoundAdmittedAcceptanceRefused`, `BoundAdmittedCallFailed`, `ValueRefusalAcceptanceRefused`, `UnexpectedErrorDisposition`, `UnexpectedRefusalDetail`) and `None` on all leaf variants.
//!   Dependency: closed identifier `name()` methods and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and returns the exact `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_delivery_stage_producer_contract`):
//! - `BRANCH-PRODUCER-EMPTY-OR-UNREGISTERED`: Condition: `payload.cases.is_empty()` or `!deps.call_deps.members.contains_key(&params.declaration.member_id())`.
//!   Decision: refuses vacuous producer-contract runs and runs against an unregistered member before invoking `call_delivery_stage`.
//!   Dependency: `BTreeMap::contains_key` and `DeliveryStageMemberDeclaration::member_id`.
//!   Outcome: resolves to `Err(DeliveryStageContractError::EmptySection { section: DeliveryStageContractSection::Accepted })` or `Err(DeliveryStageContractError::UnregisteredMember { identifier: params.declaration.member_id() })`.
//! - `BRANCH-PRODUCER-PORT-PLAN-MISMATCH`: Condition: a case at `case_index` carries `port_params` disagreeing with `plan_params` (`selected_form`, `release_form`, `compatibility_statement_form`, `expected_verifier_form`, `enforces_delivery_only_ownership_guard`) or `params.declaration.finality_for_operation`, OR carries a `ResumeByKey` envelope whose `operation_kind`, `selected_form` declaration membership, or `execution_scope_kind` is invalid for `port_params.finality`.
//!   Decision: refuses misconfigured producer cases ahead of invocation so every verified output matches admitted plan parameters and declared finality.
//!   Dependency: `DeliveryStageMemberDeclaration::accepts_form`, `DeliveryStageMemberDeclaration::finality_for_operation`, and `DeliveryStageFinalityDeclaration`.
//!   Outcome: resolves to `Err(DeliveryStageContractError::PortPlanParamsMismatch { section: DeliveryStageContractSection::Accepted, case_index })`.
//! - `BRANCH-PRODUCER-ACCEPTANCE-REFUSED`: Condition: a `Fresh` case at `case_index` fails `admit_delivery_stage_composition(params.declaration, case.plan_params, extract_delivery_stage_input_forms(fresh_input))`.
//!   Decision: validates every `Fresh` producer case through [`crate::acceptance`] ahead of calling `call_delivery_stage` (`CD-01` to `CD-06`, `CD-08`).
//!   Dependency: `extract_delivery_stage_input_forms` and `admit_delivery_stage_composition` from [`crate::acceptance`].
//!   Outcome: resolves to `Err(DeliveryStageContractError::ProducerAcceptanceRefused { case_index, refusal: Box::new(refusal) })`.
//! - `BRANCH-PRODUCER-CALL-FAILED`: Condition: an admitted `Fresh` or valid `ResumeByKey` case resolves to `Err(error)` through `call_delivery_stage`.
//!   Decision: preserves `error` unchanged inside `ProducerCallFailed` so disposition, opaque member-source downcasting, and moved single-use recovery remain inspectable.
//!   Dependency: `call_delivery_stage`.
//!   Outcome: resolves to `Err(DeliveryStageContractError::ProducerCallFailed { case_index, error: Box::new(error) })`.
//! - `BRANCH-PRODUCER-OUTPUT-DEFECT`: Condition: `call_delivery_stage` resolves to `Ok(output)` violating computed output-form conformance across delivery receipts, archive/claim outputs, or custody/hygiene invariants:
//!   wrong `DeliveryStageOutput` / `ClaimLineageOutput` arm (`OutputArmMismatch`), invalid `EnvelopeProduct::decode_receipt` (`EnvelopeReceiptInvalid`), invalid `DeliveryStatementProduct::decode_receipt` (`StatementReceiptInvalid`), invalid relational `DeliveryProofProduct::decode_receipt` paired with `expected_statement: Some(&delivery_statement)` (`ProofReceiptInvalid`, `CD-03`), invalid `IntervalIndex::decode_receipt` (`IntervalReceiptInvalid`), mismatched or invalid `PaymentAssetId::decode_receipt` (`PaymentAssetMismatch`), `observed_tier` below `minimum_settlement_tier` (`SettlementTierBelowMinimum`), or invalid `PqKeyCommitment::decode_receipt(InitialMlDsa87Anchor)` (`PqAnchorReceiptInvalid`);
//!   wrong `single_use_commit_receipts` count, ascending slot order, single-use form, or commit mode (`CommitReceiptsMismatch`), wrong `ArchiveRecoveryChannel` (`ArchiveChannelMismatch`, `CD-04`), invalid `MerkleRootProduct::decode_receipt` (`SidecarRootReceiptInvalid`, `CD-06`), invalid `IssuanceSecretProduct::decode_receipt` (`HandedOverSecretReceiptInvalid`, `CD-06`, `CD-08`), invalid `ParameterSetProduct::decode_receipt` (`RetiredParameterSetReceiptInvalid`, `CD-06`), wrong `SettlementOutcomeEnvelope` version, payload kind, or `EncryptedSingleUseClaimOnce` custody (`OutcomeEnvelopeNonConformant`), wrong `DeliveryStageSagaHookReceipt` `operation_kind` on `SagaFinalizer`/`SagaCompensation` (`SagaHookReceiptMismatch`), or raw `HandedOverIssuanceSecret` bytes appearing in `format!("{output:?}")` (`DiagnosticSecretLeak`).
//!   Decision: checks every emitted product exclusively through its owning package's `decode_receipt` conformance check against the output forms computed by `admit_delivery_stage_composition` (or derived from `selected_form` on `ResumeByKey`) and fails closed on the exact `DeliveryStageOutputDefect`.
//!   Dependency: product `decode_receipt` methods across `protocol_products`, `SettlementTierIdentifier::satisfies_minimum`, `SettlementOutcomeEnvelope::record_version`, `SettlementOutcomeEnvelope::payload`, and `IssuanceSecretProduct::expose_for_custody`.
//!   Outcome: resolves to `Err(DeliveryStageContractError::ProducerOutputDefect { case_index, defect })`.
//! - `BRANCH-PRODUCER-MISSING-FORM-COVERAGE`: Condition: every submitted case passes, yet at least one `DeliveryStageFormDescriptor` in `params.declaration.accepted_forms()` was not covered by an admitted `Fresh` case.
//!   Decision: compares `verified_forms` against `params.declaration.accepted_forms()` in canonical ascending `BTreeSet` order so resume-only or partial runs cannot pass producer contracts (`CD-01` to `CD-06`, `CD-08`).
//!   Dependency: `DeliveryStageMemberDeclaration::accepted_forms` and `BTreeSet::difference`.
//!   Outcome: resolves to `Err(DeliveryStageContractError::MissingDeclaredFormCoverage { missing_form })`.
//! - `BRANCH-PRODUCER-SUCCESS`: Condition: every submitted case passes and `verified_forms` covers every `DeliveryStageFormDescriptor` in `params.declaration.accepted_forms()` (`CD-01` to `CD-06`, `CD-08`).
//!   Decision: tallies verified total, `Fresh`, and `ResumeByKey` counts via `usize::checked_add` alongside ordered `verified_forms` and `verified_operations`.
//!   Dependency: `admit_delivery_stage_composition`, `call_delivery_stage`, product `decode_receipt` methods, and `usize::checked_add`.
//!   Outcome: resolves to `Ok(DeliveryStageProducerContractSuccessReturn { cases_verified, fresh_cases_verified, resume_cases_verified, verified_forms, verified_operations })`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_delivery_stage_consumer_contract`):
//! - `BRANCH-CONSUMER-EMPTY-OR-UNREGISTERED`: Condition: any of `payload.accepted_cases`, `payload.bound_admitted_cases`, `payload.refused_form_cases`, or `payload.value_refusal_cases` is empty (checked in `DeliveryStageContractSection::ALL` order), or `!deps.call_deps.members.contains_key(&params.declaration.member_id())`.
//!   Decision: refuses incomplete consumer-contract suites missing accepted forms, boundary-exact cases, unaccepted/out-of-bounds form refusals, or malformed-encoding/invalid-value refusals, and refuses unregistered members.
//!   Dependency: `BTreeMap::contains_key` and `DeliveryStageMemberDeclaration::member_id`.
//!   Outcome: resolves to `Err(DeliveryStageContractError::EmptySection { section })` or `Err(DeliveryStageContractError::UnregisteredMember { identifier: params.declaration.member_id() })`.
//! - `BRANCH-CONSUMER-ACCEPTED-OR-BOUND-FAILED`: Condition: delegating `payload.accepted_cases` to `run_delivery_stage_producer_contract` returns `Err(err)`, OR a boundary-exact case in `payload.bound_admitted_cases` at `case_index` fails port/plan parity (`PortPlanParamsMismatch { section: BoundAdmitted, case_index }`), `admit_delivery_stage_composition` (`BoundAdmittedAcceptanceRefused`), `call_delivery_stage` (`BoundAdmittedCallFailed`), or output `decode_receipt` conformance (`BoundAdmittedOutputDefect`).
//!   Decision: proves every accepted form combination and every declared-bound extreme succeeds and emits conformant outputs (`CD-01` to `CD-06`, `CD-08`).
//!   Dependency: `run_delivery_stage_producer_contract`, `admit_delivery_stage_composition`, `call_delivery_stage`, and product `decode_receipt` methods.
//!   Outcome: resolves to the matching `Err(DeliveryStageContractError)`.
//! - `BRANCH-CONSUMER-REFUSED-FORM-VIOLATION`: Condition: a `payload.refused_form_cases` entry at `case_index` fails acceptance-level or runtime refusal verification, or `CD-08` grant refusal coverage is missing:
//!   `admit_delivery_stage_composition` returns `Ok(output_forms)` (`RefusedFormUnexpectedlyAdmitted`), `expect_entitlement_scope_grant_refusal == true` while acceptance returns a refusal other than `HolderAssistedGrantRefusedForEntitlementScope` (`RefusedFormPayloadMismatch`), or `port_params.is_some() != runtime_payload.is_some()` or `runtime_payload`'s extracted forms disagree with `case.input_forms` (`RefusedFormPayloadMismatch`);
//!   runtime `call_delivery_stage` returns `Ok(_)` (`RefusedFormCallSucceeded`), returns `Err(error)` with `disposition() != ValueRefusal` (`UnexpectedErrorDisposition`), returns a refusal kind other than `Some(DeliveryStageRefusalKind::EntitlementScopeGrant)` when `expect_entitlement_scope_grant_refusal == true` (`UnexpectedRefusalDetail`, `CD-08`), leaks secret bytes in `Debug`/`Display` (`ErrorDiagnosticSecretLeak`), or fails to return exact unconsumed single-use inputs matching pre-call `DeliveryStageRecoveredInputForms` and `KMAC256` `KeyedDigest`s (`SingleUseRecoveryMismatch`);
//!   or `params.declaration.accepted_input_slots().contains_key(&DeliveryStageOperationKind::AssetScopeGrant)` with zero runtime `expect_entitlement_scope_grant_refusal == true` cases (`MissingEntitlementScopeGrantRefusalCoverage`, `CD-08`).
//!   Decision: proves every unaccepted closed form-descriptor variant, just-outside-bound descriptor, and `CD-08` entitlement-scope grant attempt is refused at acceptance and runtime with `ValueRefusal` and intact single-use move recovery.
//!   Dependency: `admit_delivery_stage_composition`, `extract_delivery_stage_input_forms`, `call_delivery_stage`, single-use `keyed_digest` methods across `protocol_products`, and `DeliveryStageError::into_unconsumed_inputs`.
//!   Outcome: resolves to the matching `Err(DeliveryStageContractError)`.
//! - `BRANCH-CONSUMER-VALUE-REFUSAL-VIOLATION`: Condition: for a `payload.value_refusal_cases` entry at `case_index`, `port_params` disagrees with `plan_params` or `payload.envelope` is `ResumeByKey` (`PortPlanParamsMismatch { section: ValueRefusal, case_index }`), `admit_delivery_stage_composition` returns `Err(refusal)` (`ValueRefusalAcceptanceRefused`), `call_delivery_stage` returns `Ok(_)` (`ValueRefusalCallSucceeded`), `call_delivery_stage` returns `Err(error)` with `disposition() != ValueRefusal` (`UnexpectedErrorDisposition`), error `Debug`/`Display` leaks secret bytes (`ErrorDiagnosticSecretLeak`), or `error.into_unconsumed_inputs()` fails to match pre-call `DeliveryStageRecoveredInputForms` and `KMAC256` `KeyedDigest`s across every single-use slot (`SingleUseRecoveryMismatch`).
//!   Decision: proves malformed encodings (seeded from owning `protocol-products` `arb_malformed_*` generators) and invalid runtime values under accepted form descriptors fail closed with `DeliveryStageDisposition::ValueRefusal`, secret-free diagnostics, and intact single-use move recovery (`CD-01` to `CD-06`, `CD-08`).
//!   Dependency: `extract_delivery_stage_input_forms`, `admit_delivery_stage_composition`, `call_delivery_stage`, single-use `keyed_digest` methods across `protocol_products`, and `DeliveryStageError::into_unconsumed_inputs`.
//!   Outcome: resolves to the matching `Err(DeliveryStageContractError)`.
//! - `BRANCH-CONSUMER-SUCCESS`: Condition: all four sections (`accepted_cases`, `bound_admitted_cases`, `refused_form_cases`, `value_refusal_cases`) pass every acceptance, conformance, unaccepted-variant, `CD-08` entitlement-scope refusal, declared-bound, malformed-encoding `ValueRefusal`, secret-free diagnostic, and single-use move-recovery invariant (`CD-01` to `CD-06`, `CD-08`).
//!   Decision: tallies verified counts across all four sections and single-use recoveries via `usize::checked_add`.
//!   Dependency: `run_delivery_stage_producer_contract`, `admit_delivery_stage_composition`, `call_delivery_stage`, single-use `keyed_digest` methods, and `usize::checked_add`.
//!   Outcome: resolves to `Ok(DeliveryStageConsumerContractSuccessReturn { accepted_cases_verified, bound_admitted_cases_verified, refused_form_cases_verified, runtime_refused_form_cases_verified, value_refusal_cases_verified, single_use_recoveries_verified, verified_forms, verified_operations })`.

mod call_dispatch;
mod call_telemetry;
#[cfg(any(test, feature = "test-support"))]
mod contract_forms_and_recovery;
#[cfg(any(test, feature = "test-support"))]
mod contract_output_check;
#[cfg(any(test, feature = "test-support"))]
mod contract_output_claim;
#[cfg(any(test, feature = "test-support"))]
mod contract_recovery;
#[cfg(any(test, feature = "test-support"))]
mod contract_runners;
#[cfg(any(test, feature = "test-support"))]
mod contract_types;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call;
#[cfg(test)]
mod test_call_outcomes;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_consumer_refusals;
#[cfg(test)]
mod test_contract_types;
#[cfg(test)]
mod test_extract_forms;
#[cfg(test)]
mod test_fixtures;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_producer_defects;

pub use self::call_dispatch::call_delivery_stage;
#[cfg(test)]
use self::contract_forms_and_recovery::extract_delivery_stage_input_forms;
#[cfg(any(test, feature = "test-support"))]
pub use self::contract_runners::{
    run_delivery_stage_consumer_contract, run_delivery_stage_producer_contract,
};
pub use self::interface::{
    DeliveryStageCallDeps, DeliveryStageCallFn, DeliveryStageCallFuture, DeliveryStageCallParams,
    DeliveryStageCallReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    DeliveryStageConsumerContractFn, DeliveryStageConsumerContractFuture,
    DeliveryStageConsumerContractParams, DeliveryStageConsumerContractPayload,
    DeliveryStageConsumerContractReturn, DeliveryStageConsumerContractSuccessReturn,
    DeliveryStageConsumerRefusedFormCase, DeliveryStageConsumerValueRefusalCase,
    DeliveryStageContractDeps, DeliveryStageContractError, DeliveryStageContractSection,
    DeliveryStageOutputDefect, DeliveryStageProducerCase, DeliveryStageProducerContractFn,
    DeliveryStageProducerContractFuture, DeliveryStageProducerContractParams,
    DeliveryStageProducerContractPayload, DeliveryStageProducerContractReturn,
    DeliveryStageProducerContractSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeliveryStageCallDepsOverrides, DeliveryStageCallParamsOverrides,
    DeliveryStageConsumerContractParamsOverrides, DeliveryStageConsumerContractPayloadOverrides,
    DeliveryStageConsumerContractSuccessReturnOverrides,
    DeliveryStageConsumerRefusedFormCaseOverrides, DeliveryStageConsumerValueRefusalCaseOverrides,
    DeliveryStageContractDepsOverrides, DeliveryStageProducerCaseOverrides,
    DeliveryStageProducerContractParamsOverrides, DeliveryStageProducerContractPayloadOverrides,
    DeliveryStageProducerContractSuccessReturnOverrides, build_delivery_stage_call_deps,
    build_delivery_stage_call_params, build_delivery_stage_consumer_contract_params,
    build_delivery_stage_consumer_contract_payload,
    build_delivery_stage_consumer_contract_success_return,
    build_delivery_stage_consumer_refused_form_case,
    build_delivery_stage_consumer_value_refusal_case, build_delivery_stage_contract_deps,
    build_delivery_stage_producer_case, build_delivery_stage_producer_contract_params,
    build_delivery_stage_producer_contract_payload,
    build_delivery_stage_producer_contract_success_return, mock_call_delivery_stage,
    mock_run_delivery_stage_consumer_contract, mock_run_delivery_stage_producer_contract,
};
