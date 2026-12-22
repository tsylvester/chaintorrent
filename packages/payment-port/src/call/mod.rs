//! Single `payment-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes alongside `test-support` producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::delivery_statements`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This folder owns the sole family call entrypoint (`call_payment`) into `payment-port`, dispatching payment lock creation (`CreateLock`, `Compensable`), delivery-gated settlement release (`ReleaseOnDelivery`, `Terminal`), lapsed-deadline or `Base` `B_freeze` expiry auto-refund (`RefundOnExpiry`, `Terminal`), and key-only `ResumeByKey` recovery strictly through the `BTreeMap<PaymentIdentifier, Arc<dyn IPaymentPort>>` table in `PaymentCallDeps` without returning or naming any concrete, adapter, vendor, wallet, RPC, DEX, or exchange-rate oracle type (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//! Every call executes inside a direct `tracing` span carrying run-key metadata, operation identifier, member identifier, and `call_deadline_millis` (with zero raw secret bytes, zero raw signed-intent bytes, and zero direct OS clock reads), validates stage plan parameters, member alignment, `BuyerSelfFunded` nonzero funding posture (`RO-02`), `CAIP-19` `bytes64` `payment_asset_id` identity (`BS28`, `LC-10`), lock-expiry bounds, and `Fresh` or `ResumeByKey` slot form descriptors prior to invoking `IPaymentPort::invoke`, and verifies emitted `PaymentSettlementOutput` conformance (`output_form`, `lock_id`, `lifecycle_state`, `payment_asset_id`, `settled_tier`, and `outcome_envelope.record_version()`) on return (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//! Pre-dispatch refusals and adapter-raised `ValueRefusal` or `PreEffectFailure` errors return move-only single-use `SignedIntentProduct` inputs intact inside `PaymentError` via `UnconsumedPaymentInputs` from [`crate::declaration`] and [`crate::error`] (backed by `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] and `SignedIntentProduct` from [`protocol_products::intent_and_voucher_forms`]) and propagate adapter errors unchanged so opaque member sources remain recoverable by type.
//! Emitted settlement receipts preserve `KeyedDigest` settlement digests from [`boundary_wrappers::secret_wrapper`] and additive-versioned `SettlementOutcomeEnvelope` records from [`boundary_wrappers::idempotency_primitives`] across `PaymentAssetId`, `PrincipalId`, `EntitlementId`, `IntervalIndex`, `DeploymentId`, `SettlementTierIdentifier`, `DeliveryStatementProduct`, `DeliveryProofProduct`, and `Caip2ChainId` from [`protocol_products::deployment_identity`], [`protocol_products::delivery_statements`], and [`protocol_products::intent_and_voucher_forms`].
//! Behind `#[cfg(any(test, feature = "test-support"))]`, this folder also owns reusable producer-contract (`run_payment_producer_contract`) and consumer-contract (`run_payment_consumer_contract`) test runners invoking `admit_payment_composition` from [`crate::acceptance`] and `call_payment` over any candidate `IPaymentPort` implementation so concrete and adapter packages verify every accepted form, rejected form, declared bound, malformed `ValueRefusal`, and single-use input recovery without coupling to concrete types or producer-consumer stage pairs.
//! `call_payment` itself validates `PaymentPlanParams` and boundary descriptors directly rather than invoking `admit_payment_composition` because `PaymentMemberDeclaration`, checked amount-range bounds, and `PaymentStageFinalityWiring` belong to the pre-construction DAG fold and the `test-support` contract runners, keeping runtime dispatch free of declaration re-assembly.
//!
//! Requirements:
//! - `LC-05`
//! - `LC-10`
//! - `RO-02`
//! - `BS28`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants, zero production `Default` implementations, and zero concrete, adapter, vendor, wallet, RPC, DEX, or exchange-rate oracle types):
//! - Production family-call signature types and entrypoint:
//!   - `PaymentCallDeps` (`Clone`, metadata-only `std::fmt::Debug`, zero production `Default`):
//!     - `pub members: std::collections::BTreeMap<PaymentIdentifier, std::sync::Arc<dyn IPaymentPort>>` holding only the constructed `IPaymentPort` handles keyed by closed-set `PaymentIdentifier` (`Native`, `ContractAsset`) from [`crate::declaration`] and [`crate::port`].
//!     - Hand-implemented `std::fmt::Debug` formats only the ordered slice of selected `PaymentIdentifier::name` keys so diagnostic output remains deterministic and secret-free without requiring `Debug` on `dyn IPaymentPort`.
//!   - `PaymentCallParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`):
//!     - `pub identifier: PaymentIdentifier` selecting the target `payment-port` member (`Native` or `ContractAsset`, `BS28`, `LC-10`).
//!     - `pub plan_params: PaymentPlanParams` carrying the fold-admitted `PaymentPlanParams` (`member_id`, `operation_kind`, `funding_mode`, `chain_id`, `payment_asset_id`, `minimum_settlement_tier`, `max_lock_expiry_window_seconds`, `call_deadline_millis`, `outcome_record_version`) from [`crate::declaration`].
//!   - Named direct two-arm return, heap-allocated `Send` future, and function-pointer aliases (zero per-function return wrapper structs, zero `async fn`, and zero `impl Trait` opaque return types):
//!     - `PaymentCallReturn = PaymentPortInvokeReturn` (`Result<PaymentSettlementOutput, PaymentError>` over [`crate::declaration`] and [`crate::error`]).
//!     - `PaymentCallFuture<'a> = PaymentPortInvokeFuture<'a>` (`std::pin::Pin<Box<dyn std::future::Future<Output = PaymentCallReturn> + Send + 'a>>` from [`crate::port`]).
//!     - `PaymentCallFn = for<'a> fn(&'a PaymentCallDeps, PaymentCallParams, PaymentCallPayload) -> PaymentCallFuture<'a>`.
//!   - Sole family entrypoint: `pub fn call_payment<'a>(deps: &'a PaymentCallDeps, params: PaymentCallParams, payload: PaymentCallPayload) -> PaymentCallFuture<'a>` executing `PaymentCallEnvelope::Fresh(Box<PaymentFreshInput>)` (`Lock`, `Release`, `Refund`) or `PaymentCallEnvelope::ResumeByKey(PaymentResumeByKeyRequest)` under `PaymentExecutionContext` (`ExecutionStageIdempotencyKey`, `FencingToken`, `InputFingerprint`, `observed_at_unix_seconds`) and returning `PaymentSettlementOutput` or `PaymentError` directly.
//!   - Direct `tracing` instrumentation and concurrency guarantees: `call_payment` executes inside a `tracing` span carrying `execution_scope = payload.context.idempotency_key.execution_scope_kind().name()`, `issued_at_unix_millis`, `fencing_token = payload.context.fencing_token.sequence()`, `member_id = params.identifier.name()`, `operation_kind = params.plan_params.operation_kind.name()`, and `call_deadline_millis = params.plan_params.call_deadline_millis`, emits a structured `tracing` outcome event carrying `output_form` and `lifecycle_state` on success or `disposition`, `refusal_detail_kind` (or opaque member-source presence), and `recovery_action` on error (never raw secret bytes or raw signed-intent bytes), holds no lock guard or borrowed cell across `.await`, performs no blocking I/O, and remains cancel-safe.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Production-type builders and function mock:
//!     - `PaymentCallDepsOverrides` (`#[derive(Default)]`, empty overrides struct because `members` is a handed port-handle map) and `build_payment_call_deps(members: std::collections::BTreeMap<PaymentIdentifier, std::sync::Arc<dyn IPaymentPort>>, _overrides: PaymentCallDepsOverrides) -> PaymentCallDeps`.
//!     - `PaymentCallParamsOverrides` (`#[derive(Default)]`, `pub identifier: Option<PaymentIdentifier>`, `pub plan_params: Option<PaymentPlanParams>`) and `build_payment_call_params(overrides: PaymentCallParamsOverrides) -> PaymentCallParams` (defaulting `identifier` to `PaymentIdentifier::Native` and delegating `plan_params` to `build_payment_plan_params` from [`crate::declaration`]).
//!     - `pub fn mock_call_payment<'a>(_deps: &'a PaymentCallDeps, _params: PaymentCallParams, _payload: PaymentCallPayload) -> PaymentCallFuture<'a>` matching `PaymentCallFn` identically and resolving immediately to `Ok(PaymentSettlementOutput::Locked(Box::new(build_payment_lock_receipt(Default::default()))))`.
//!   - Closed contract-check identifier and secret-free contract-violation error:
//!     - `PaymentConsumerContractCheckKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), exposing `ALL` in strictly ascending derived `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, and distinct nonzero `const fn wire_code(self) -> u8` (`1_u8..=7_u8`, `0_u8` reserved): `UnacceptedInputForm` (`"unaccepted_input_form"`, `1_u8`), `SponsoredSubsidyRefusal` (`"sponsored_subsidy_refusal"`, `2_u8`), `UnboundOrMismatchedPaymentAsset` (`"unbound_or_mismatched_payment_asset"`, `3_u8`), `ExpiryWindowOutOfBounds` (`"expiry_window_out_of_bounds"`, `4_u8`), `AmountOutOfBounds` (`"amount_out_of_bounds"`, `5_u8`), `CallDeadlineOutOfBounds` (`"call_deadline_out_of_bounds"`, `6_u8`), and `MalformedAcceptedInput` (`"malformed_accepted_input"`, `7_u8`).
//!     - `PaymentContractViolation` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, delegating `Error::source` solely on `Declaration` and `Composition`):
//!       - `Declaration(PaymentDeclarationError)` and `Composition(PaymentCompositionRefusal)`.
//!       - `MissingChainIdForNamespace { chain_namespace: Caip2ChainNamespace }`.
//!       - `UnexpectedFailure { operation_kind: PaymentOperationKind, input_form: PaymentInputFormDescriptor, disposition: PaymentDisposition, refusal_detail_kind: Option<PaymentRefusalDetailKind> }`.
//!       - `NonConformingOutput { expected_output_form: PaymentOutputFormDescriptor, expected_lock_id: PaymentLockId, offending_slot: PaymentReceiptSlot }`.
//!       - `UnexpectedAcceptance { check_kind: PaymentConsumerContractCheckKind, input_form: PaymentInputFormDescriptor }`.
//!       - `WrongRefusalDisposition { check_kind: PaymentConsumerContractCheckKind, actual_disposition: PaymentDisposition }`.
//!       - `MissingUnconsumedInputRecovery { check_kind: PaymentConsumerContractCheckKind, input_form: PaymentInputFormDescriptor }`.
//!       - `ResumeByKeyReturnedUnconsumedInputs { lock_id: PaymentLockId }`.
//!   - Reusable producer-contract runner (`run_payment_producer_contract`):
//!     - `PaymentProducerContractParams` (`Clone`, metadata-only `std::fmt::Debug`, zero production `Default`; `pub declaration: PaymentMemberDeclaration`, `pub member: std::sync::Arc<dyn IPaymentPort>`, `pub min_payment_amount: CheckedPaymentAmount`, `pub max_payment_amount: CheckedPaymentAmount`, `pub chain_ids_by_namespace: std::collections::BTreeMap<Caip2ChainNamespace, Caip2ChainId>`, `pub sample_seed: u64`), with `PaymentProducerContractParamsOverrides` (`#[derive(Default)]`, optional overrides for `declaration`, `min_payment_amount`, `max_payment_amount`, `chain_ids_by_namespace`, `sample_seed`) and `build_payment_producer_contract_params(member: std::sync::Arc<dyn IPaymentPort>, overrides: PaymentProducerContractParamsOverrides) -> PaymentProducerContractParams`.
//!     - `PaymentProducerContractReport` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`; `pub member_id: PaymentIdentifier`, `pub checked_input_forms: std::collections::BTreeSet<PaymentInputFormDescriptor>`, `pub verified_output_forms: std::collections::BTreeSet<PaymentOutputFormDescriptor>`, `pub executed_case_count: usize`), with `PaymentProducerContractReportOverrides` (`#[derive(Default)]`) and `build_payment_producer_contract_report(overrides: PaymentProducerContractReportOverrides) -> PaymentProducerContractReport`.
//!     - Named aliases `PaymentProducerContractReturn = Result<PaymentProducerContractReport, PaymentContractViolation>`, `PaymentProducerContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = PaymentProducerContractReturn> + Send + 'a>>`, and `RunPaymentProducerContractFn = fn(PaymentProducerContractParams) -> PaymentProducerContractFuture<'static>`, implemented by `pub fn run_payment_producer_contract(params: PaymentProducerContractParams) -> PaymentProducerContractFuture<'static>`.
//!   - Reusable consumer-contract runner (`run_payment_consumer_contract`):
//!     - `PaymentConsumerContractParams` (`Clone`, metadata-only `std::fmt::Debug`, zero production `Default`; `pub declaration: PaymentMemberDeclaration`, `pub member: std::sync::Arc<dyn IPaymentPort>`, `pub min_payment_amount: CheckedPaymentAmount`, `pub max_payment_amount: CheckedPaymentAmount`, `pub chain_ids_by_namespace: std::collections::BTreeMap<Caip2ChainNamespace, Caip2ChainId>`, `pub sample_seed: u64`), with `PaymentConsumerContractParamsOverrides` (`#[derive(Default)]`, optional overrides for `declaration`, `min_payment_amount`, `max_payment_amount`, `chain_ids_by_namespace`, `sample_seed`) and `build_payment_consumer_contract_params(member: std::sync::Arc<dyn IPaymentPort>, overrides: PaymentConsumerContractParamsOverrides) -> PaymentConsumerContractParams`.
//!     - `PaymentConsumerContractReport` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`; `pub member_id: PaymentIdentifier`, `pub accepted_form_cases_passed: usize`, `pub unaccepted_form_refusals_verified: usize`, `pub boundary_checks_verified: usize`, `pub malformed_value_refusals_verified: usize`, `pub single_use_recoveries_verified: usize`), with `PaymentConsumerContractReportOverrides` (`#[derive(Default)]`) and `build_payment_consumer_contract_report(overrides: PaymentConsumerContractReportOverrides) -> PaymentConsumerContractReport`.
//!     - Named aliases `PaymentConsumerContractReturn = Result<PaymentConsumerContractReport, PaymentContractViolation>`, `PaymentConsumerContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = PaymentConsumerContractReturn> + Send + 'a>>`, and `RunPaymentConsumerContractFn = fn(PaymentConsumerContractParams) -> PaymentConsumerContractFuture<'static>`, implemented by `pub fn run_payment_consumer_contract(params: PaymentConsumerContractParams) -> PaymentConsumerContractFuture<'static>`.
//!
//! Branches (`PaymentCallDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CALL-DEPS-DEBUG-METADATA-ONLY`: Condition: `PaymentCallDeps` is formatted via `std::fmt::Debug`. Decision: renders the ordered `BTreeMap` keys via `PaymentIdentifier::name` without inspecting port implementations or emitting secret material. Dependency: `PaymentIdentifier::name` from [`crate::declaration`] and `std::fmt::Formatter::debug_struct`. Outcome: writes metadata-only `Debug` output listing selected member names and returns `std::fmt::Result`.
//!
//! Branches (`call_payment`):
//! - `BRANCH-CALL-MEMBER-ID-MISMATCH`:
//!   Condition: `params.plan_params.member_id != params.identifier`.
//!   Decision: refuses mismatched member selection before port lookup or effect, emits structured error telemetry, and moves any `Fresh` single-use signed intent into `UnconsumedPaymentInputs` (`BS28`, `LC-10`).
//!   Dependency: `PaymentCallEnvelope::operation_kind`, `PaymentCallEnvelope::lock_id`, `PaymentCallEnvelope::try_into_unconsumed_inputs` from [`crate::declaration`], and `PaymentError::try_from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(PaymentError)` with `PaymentDisposition::PreEffectFailure`, `member_id: Some(params.identifier)`, `operation_kind: Some(envelope_operation)`, `lock_id: Some(lock_id)`, `PaymentRefusalDetail::Declaration(PaymentDeclarationError::MemberIdentifierMismatch { expected_member: params.identifier, actual_member: params.plan_params.member_id })`, and `Some(UnconsumedPaymentInputs)` on `Fresh` or `None` on `ResumeByKey`.
//! - `BRANCH-CALL-INVALID-PLAN-PARAMS`:
//!   Condition: `params.plan_params.member_id == params.identifier` and `params.plan_params.validate()` returns `Err(error)` (refusing `SponsoredSubsidy` under `RO-02`, raw-`Digest` or cross-kind `CAIP-19` `payment_asset_id` under `BS28` and `LC-10`, `Included` settlement tier under `LC-05` and `RO-02`, or out-of-bounds lock expiry or call deadline).
//!   Decision: refuses invalid stage plan parameters before port lookup or effect, propagates `PaymentDeclarationError` unchanged, emits structured error telemetry, and moves any `Fresh` single-use signed intent into `UnconsumedPaymentInputs` (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `PaymentPlanParams::validate`, `PaymentCallEnvelope::operation_kind`, `PaymentCallEnvelope::lock_id`, `PaymentCallEnvelope::try_into_unconsumed_inputs` from [`crate::declaration`], and `PaymentError::try_from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(PaymentError)` with `PaymentDisposition::PreEffectFailure`, `member_id: Some(params.identifier)`, `operation_kind: Some(envelope_operation)`, `lock_id: Some(lock_id)`, `PaymentRefusalDetail::Declaration(error)`, and `Some(UnconsumedPaymentInputs)` on `Fresh` or `None` on `ResumeByKey`.
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER`:
//!   Condition: `params.plan_params` is valid and aligned with `params.identifier`, and `deps.members.get(&params.identifier)` returns `None`.
//!   Decision: fails closed on an unselected `PaymentIdentifier` without touching any other port member, emits structured error telemetry, and recovers any `Fresh` single-use signed intent by move (`BS28`, `LC-10`).
//!   Dependency: `std::collections::BTreeMap::get`, `PaymentCallEnvelope::operation_kind`, `PaymentCallEnvelope::lock_id`, `PaymentCallEnvelope::try_into_unconsumed_inputs` from [`crate::declaration`], and `PaymentError::try_from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(PaymentError)` with `PaymentDisposition::PreEffectFailure`, `member_id: Some(params.identifier)`, `operation_kind: Some(envelope_operation)`, `lock_id: Some(lock_id)`, `PaymentRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, and `Some(UnconsumedPaymentInputs)` on `Fresh` or `None` on `ResumeByKey`.
//! - `BRANCH-CALL-ENVELOPE-OPERATION-MISMATCH`:
//!   Condition: selected member exists in `deps.members`, and `payload.envelope.operation_kind() != params.plan_params.operation_kind`.
//!   Decision: refuses a `Fresh` or `ResumeByKey` envelope targeting an operation other than `params.plan_params.operation_kind` before calling `IPaymentPort::invoke`, emits structured error telemetry, and recovers any `Fresh` single-use signed intent by move (`LC-05`, `LC-10`).
//!   Dependency: `PaymentCallEnvelope::operation_kind`, `PaymentCallEnvelope::lock_id`, `PaymentCallEnvelope::try_into_unconsumed_inputs` from [`crate::declaration`], and `PaymentError::try_from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(PaymentError)` with `PaymentDisposition::ValueRefusal`, `member_id: Some(params.identifier)`, `operation_kind: Some(envelope_operation)`, `lock_id: Some(lock_id)`, `PaymentRefusalDetail::ReceiptFormRefusal { expected_slot: PaymentReceiptSlot::InputForm }` on `Fresh` or `PaymentReceiptSlot::OutputForm` on `ResumeByKey`, and `Some(UnconsumedPaymentInputs)` on `Fresh` or `None` on `ResumeByKey`.
//! - `BRANCH-CALL-FRESH-INPUT-FORM-INVALID`:
//!   Condition: `payload.envelope` is `PaymentCallEnvelope::Fresh(fresh)` and `fresh.input_form().validate_form()` returns `Err(error)`.
//!   Decision: refuses malformed or internally inconsistent `PaymentInputFormDescriptor` prior to port dispatch, emits structured error telemetry, and returns the move-only `SignedIntentProduct` intact inside `UnconsumedPaymentInputs` (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `PaymentFreshInput::input_form`, `PaymentInputFormDescriptor::validate_form`, `PaymentFreshInput::lock_id`, `PaymentFreshInput::into_unconsumed_inputs` from [`crate::declaration`], and `PaymentError::try_from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(PaymentError)` with `PaymentDisposition::ValueRefusal`, `member_id: Some(params.identifier)`, `operation_kind: Some(params.plan_params.operation_kind)`, `lock_id: Some(lock_id)`, `PaymentRefusalDetail::Declaration(error)`, and `Some(UnconsumedPaymentInputs)`.
//! - `BRANCH-CALL-FRESH-PLAN-ALIGNMENT-REFUSED`:
//!   Condition: `payload.envelope` is `PaymentCallEnvelope::Fresh(fresh)`, `fresh.input_form().validate_form()` succeeds, and any of the following holds: the `PaymentFreshInput` variant (`Lock`, `Release`, `Refund`) disagrees with the `PaymentInputFormDescriptor` variant (`LockCreation`, `DeliveryRelease`, `ExpiryRefund`); `input_form.payment_identifier() != params.identifier`; `input_form.chain_namespace() != params.plan_params.chain_id.namespace()`; `!input_form.minimum_settlement_tier().satisfies_minimum(params.plan_params.minimum_settlement_tier)`; or `Refund(req)` has `req.refund_trigger` disagreeing with `ExpiryRefund.refund_trigger`.
//!   Decision: refuses plan-misaligned `Fresh` input descriptors before calling `IPaymentPort::invoke`, emits structured error telemetry, and recovers the unconsumed `SignedIntentProduct` by move (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `PaymentFreshInput::input_form`, `PaymentInputFormDescriptor::payment_identifier`, `PaymentInputFormDescriptor::chain_namespace`, `PaymentInputFormDescriptor::minimum_settlement_tier`, `PaymentFreshInput::into_unconsumed_inputs` from [`crate::declaration`], `Caip2ChainId::namespace` from [`protocol_products::intent_and_voucher_forms`], `SettlementTierIdentifier::satisfies_minimum` from [`protocol_products::deployment_identity`], and `PaymentError::try_from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(PaymentError)` with `PaymentDisposition::ValueRefusal`, `member_id: Some(params.identifier)`, `operation_kind: Some(params.plan_params.operation_kind)`, `lock_id: Some(lock_id)`, `PaymentRefusalDetail::ReceiptFormRefusal { expected_slot: PaymentReceiptSlot::InputForm }`, and `Some(UnconsumedPaymentInputs)`.
//! - `BRANCH-CALL-FRESH-FUNDING-OR-EXPIRY-REFUSED`:
//!   Condition: `payload.envelope` is `PaymentCallEnvelope::Fresh(PaymentFreshInput::Lock(req))` with valid plan-aligned `input_form`, and either `!req.funding_mode.is_admitted_for_nonzero_payment()` (`PaymentFundingMode::SponsoredSubsidy`, `RO-02`) or `req.expiry_window.duration_seconds() > params.plan_params.max_lock_expiry_window_seconds` (`LC-10`).
//!   Decision: refuses sponsored paid lock creation or over-ceiling lock expiry before calling `IPaymentPort::invoke`, emits structured error telemetry, and returns the buyer's unconsumed `SignedIntentProduct` intact by move (`RO-02`, `LC-10`).
//!   Dependency: `PaymentFundingMode::is_admitted_for_nonzero_payment`, `PublishedLockExpiryWindow::duration_seconds`, `PaymentFreshInput::into_unconsumed_inputs` from [`crate::declaration`], and `PaymentError::try_from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(PaymentError)` with `PaymentDisposition::ValueRefusal`, `member_id: Some(params.identifier)`, `operation_kind: Some(PaymentOperationKind::CreateLock)`, `lock_id: Some(lock_id)`, `PaymentRefusalDetail::Declaration(SponsoredPaidAcquisitionRefused { .. } | ExpiryWindowExceedsMaximum { .. })`, and `Some(UnconsumedPaymentInputs)`.
//! - `BRANCH-CALL-FRESH-SLOT-FORM-MISMATCH`:
//!   Condition: `payload.envelope` is `PaymentCallEnvelope::Fresh(fresh)` with valid plan-aligned `input_form` (and valid funding and expiry on `Lock`), and any boundary slot disagrees with `params.plan_params` or `input_form`: `fresh.payment_asset_id() != &params.plan_params.payment_asset_id` or `fresh.payment_asset_id().form_descriptor() != input_form.payment_asset_form()` (`PaymentAsset`, `BS28`, `LC-10`); `buyer_principal.form_descriptor() != input_form.principal_form()` (`BuyerPrincipal`); `seller_principal.form_descriptor() != input_form.principal_form()` (`SellerPrincipal`); `entitlement_id.form_descriptor() != input_form.entitlement_form()` (`Entitlement`); on `Release`, `delivery_statement.form_descriptor() != delivery_statement_form` (`DeliveryStatement`, `LC-05`) or `delivery_proof.form_descriptor() != delivery_proof_form` (`DeliveryProof`, `LC-05`); or `fresh.signed_intent().form_descriptor() != input_form.signed_intent_form()` (`SignedIntent`).
//!   Decision: refuses mismatched product slots ahead of port dispatch and receipt decoding, emits structured error telemetry, and recovers the unconsumed `SignedIntentProduct` by move (`LC-05`, `LC-10`, `BS28`).
//!   Where several boundary slots disagree, the first in the order listed in Condition (`PaymentAsset`, `BuyerPrincipal`, `SellerPrincipal`, `Entitlement`, `DeliveryStatement`, `DeliveryProof`, `SignedIntent`) supplies `expected_slot`, matching `PaymentReceiptSlot`'s canonical `Ord` and `wire_code` order so multi-slot mismatches yield a deterministic slot.
//!   Dependency: `PaymentFreshInput::payment_asset_id`, `PaymentFreshInput::signed_intent`, `PaymentFreshInput::into_unconsumed_inputs` from [`crate::declaration`], `PaymentAssetId::form_descriptor`, `PrincipalId::form_descriptor`, `EntitlementId::form_descriptor` from [`protocol_products::deployment_identity`], `DeliveryStatementProduct::form_descriptor`, `DeliveryProofProduct::form_descriptor` from [`protocol_products::delivery_statements`], `SignedIntentProduct::form_descriptor` from [`protocol_products::intent_and_voucher_forms`], and `PaymentError::try_from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(PaymentError)` with `PaymentDisposition::ValueRefusal`, `member_id: Some(params.identifier)`, `operation_kind: Some(params.plan_params.operation_kind)`, `lock_id: Some(lock_id)`, `PaymentRefusalDetail::ReceiptFormRefusal { expected_slot }` naming the offending `PaymentReceiptSlot`, and `Some(UnconsumedPaymentInputs)`.
//! - `BRANCH-CALL-RESUME-OUTPUT-FORM-INVALID`:
//!   Condition: `payload.envelope` is `PaymentCallEnvelope::ResumeByKey(resume)` with matching `operation_kind`, and `resume.expected_output_form.validate_form()` returns `Err(error)`.
//!   Decision: refuses malformed `expected_output_form` prior to port dispatch without touching any single-use wrapper, emitting structured error telemetry (`LC-05`, `LC-10`, `BS28`).
//!   Dependency: `PaymentOutputFormDescriptor::validate_form` from [`crate::declaration`] and `PaymentError::try_from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(PaymentError)` with `PaymentDisposition::PreEffectFailure`, `member_id: Some(params.identifier)`, `operation_kind: Some(resume.operation_kind)`, `lock_id: Some(resume.lock_id)`, `PaymentRefusalDetail::Declaration(error)`, and `unconsumed_inputs: None`.
//! - `BRANCH-CALL-RESUME-OUTPUT-FORM-MISMATCH`:
//!   Condition: `payload.envelope` is `PaymentCallEnvelope::ResumeByKey(resume)` with valid `expected_output_form`, and any of `expected_output_form.operation_kind() != resume.operation_kind`, `expected_output_form.payment_identifier() != params.identifier`, `expected_output_form.chain_namespace() != params.plan_params.chain_id.namespace()`, or `expected_output_form.outcome_record_version() != params.plan_params.outcome_record_version` holds.
//!   Decision: refuses plan-misaligned `ResumeByKey` output expectations prior to port dispatch and emits structured error telemetry (`LC-05`, `LC-10`, `BS28`).
//!   Dependency: `PaymentOutputFormDescriptor` projections from [`crate::declaration`], `Caip2ChainId::namespace` from [`protocol_products::intent_and_voucher_forms`], and `PaymentError::try_from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(PaymentError)` with `PaymentDisposition::PreEffectFailure`, `member_id: Some(params.identifier)`, `operation_kind: Some(resume.operation_kind)`, `lock_id: Some(resume.lock_id)`, `PaymentRefusalDetail::ReceiptFormRefusal { expected_slot: PaymentReceiptSlot::OutputForm }`, and `unconsumed_inputs: None`.
//! - `BRANCH-CALL-PORT-ERROR-PROPAGATED`:
//!   Condition: pre-dispatch validation succeeds and `IPaymentPort::invoke(PaymentPortParams { plan_params: params.plan_params }, payload)` resolves to `Err(error)`.
//!   Decision: records structured error telemetry (disposition, refusal detail kind or member-source presence, recovery action) and propagates `error` unchanged so opaque member error sources and moved `UnconsumedPaymentInputs` survive intact (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `IPaymentPort::invoke` from [`crate::port`] and `PaymentError` accessors from [`crate::error`].
//!   Outcome: returns `Err(error)` unchanged.
//! - `BRANCH-CALL-OUTPUT-CONFORMANCE-REFUSED`:
//!   Condition: `IPaymentPort::invoke` resolves to `Ok(output)`, and any post-dispatch conformance check fails: the `PaymentSettlementOutput` variant (`Locked`, `Released`, `Refunded`), `output.output_form()`, `output.lock_id()`, `output.lifecycle_state()`, or receipt `settled_tier` (against `params.plan_params.minimum_settlement_tier`) disagrees with `expected_output_form` and `expected_lock_id` (`OutputForm`); receipt `payment_asset_id` disagrees with `params.plan_params.payment_asset_id` (`PaymentAsset`, `BS28`, `LC-10`); or `output.outcome_envelope().record_version() != params.plan_params.outcome_record_version` (`OutcomeEnvelope`).
//!   Decision: fails closed on a non-conforming settled adapter receipt without attaching unconsumed single-use inputs and emits structured error telemetry (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Where several post-dispatch conformance checks fail, the first in the order listed in Condition (`OutputForm`, `PaymentAsset`, `OutcomeEnvelope`) supplies `expected_slot`, matching `PaymentReceiptSlot`'s canonical `Ord` and `wire_code` order so outer receipt identity is reported ahead of asset binding and outcome-record version.
//!   Dependency: `IPaymentPort::invoke` from [`crate::port`], `PaymentSettlementOutput` projections and `PaymentOutputFormDescriptor::resulting_state` from [`crate::declaration`], `SettlementOutcomeEnvelope::record_version` from [`boundary_wrappers::idempotency_primitives`], `SettlementTierIdentifier::satisfies_minimum` from [`protocol_products::deployment_identity`], and `PaymentError::try_from_refusal_detail` from [`crate::error`].
//!   Outcome: returns `Err(PaymentError)` with `PaymentDisposition::SettledPostEffectFailure`, `member_id: Some(params.identifier)`, `operation_kind: Some(params.plan_params.operation_kind)`, `lock_id: Some(expected_lock_id)`, `PaymentRefusalDetail::ReceiptFormRefusal { expected_slot }` (`OutputForm`, `PaymentAsset`, or `OutcomeEnvelope`), and `unconsumed_inputs: None`.
//! - `BRANCH-CALL-FRESH-SUCCESS`:
//!   Condition: `payload.envelope` is `PaymentCallEnvelope::Fresh(fresh)`, all pre-dispatch checks succeed, `IPaymentPort::invoke` resolves to `Ok(output)` (`Locked`, `Released`, or `Refunded`), and every post-dispatch output conformance check succeeds against `fresh.input_form().expected_output_form(params.plan_params.outcome_record_version)`.
//!   Decision: records structured success telemetry (member, operation, lifecycle state, output form, outcome record version) and returns the verified settlement receipt preserving `SingleUseCommitReceipt`, `KeyedDigest`, and `SettlementOutcomeEnvelope` (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `IPaymentPort::invoke` from [`crate::port`], `PaymentInputFormDescriptor::expected_output_form` and `PaymentSettlementOutput` projections from [`crate::declaration`], `SettlementOutcomeEnvelope::record_version` from [`boundary_wrappers::idempotency_primitives`], and `SettlementTierIdentifier::satisfies_minimum` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Ok(output)` directly.
//! - `BRANCH-CALL-RESUME-SUCCESS`:
//!   Condition: `payload.envelope` is `PaymentCallEnvelope::ResumeByKey(resume)`, all pre-dispatch checks succeed, `IPaymentPort::invoke` resolves to `Ok(output)`, and every post-dispatch output conformance check succeeds against `resume.expected_output_form`.
//!   Decision: records structured success telemetry and returns the verified resumed settlement receipt without requiring re-supplied single-use inputs (`LC-05`, `LC-10`, `BS28`).
//!   Dependency: `IPaymentPort::invoke` from [`crate::port`], `PaymentSettlementOutput` projections from [`crate::declaration`], `SettlementOutcomeEnvelope::record_version` from [`boundary_wrappers::idempotency_primitives`], and `SettlementTierIdentifier::satisfies_minimum` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Ok(output)` directly.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `PaymentConsumerContractCheckKind` ordering, `name`, `wire_code`, `PaymentProducerContractParams::fmt` and `PaymentConsumerContractParams::fmt` for `std::fmt::Debug`, and `PaymentContractViolation` `Display` and `Error::source`):
//! - `BRANCH-CONTRACT-CHECK-KIND-ORDER-AND-PROJECTIONS`: Condition: `PaymentConsumerContractCheckKind::ALL`, `name(self)`, and `wire_code(self)` are inspected across all seven variants (`UnacceptedInputForm` through `MalformedAcceptedInput`). Decision: derived `Ord` ranks `ALL` in strictly ascending `wire_code` order (`1_u8..=7_u8`, `0_u8` reserved) and exhaustive `match` maps each variant to its distinct snake-case `&'static str` spelling and nonzero `u8` wire code. Dependency: `Ord::cmp`. Outcome: `ALL` and `BTreeSet` iteration match identically with distinct spellings and strictly ascending wire codes.
//! - `BRANCH-CONTRACT-PARAMS-DEBUG-METADATA-ONLY`: Condition: `PaymentProducerContractParams` or `PaymentConsumerContractParams` is formatted via `std::fmt::Debug`. Decision: renders `declaration`, `min_payment_amount`, `max_payment_amount`, `chain_ids_by_namespace`, and `sample_seed` without inspecting `member: Arc<dyn IPaymentPort>` or emitting secret material. Dependency: `std::fmt::Formatter::debug_struct`. Outcome: writes metadata-only `Debug` output and returns `std::fmt::Result`.
//! - `BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE`: Condition: any `PaymentContractViolation` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`. Decision: exhaustive `match` writes secret-free diagnostics from closed identifiers and form descriptors alone, and `source` returns `Some(inner)` solely on `Declaration(inner)` and `Composition(inner)` and `None` on every other variant. Dependency: `std::fmt::Formatter` and closed identifier `name` methods. Outcome: writes secret-free diagnostic text (`std::fmt::Result`) and returns `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_payment_producer_contract`):
//! - `BRANCH-PRODUCER-CONTRACT-INVALID-DECLARATION-OR-CHAIN`:
//!   Condition: `params.declaration.validate()` returns `Err(error)`, `params.chain_ids_by_namespace` lacks an entry for a namespace declared in `params.declaration.supported_chain_namespaces` (or its `Caip2ChainId::namespace()` disagrees with its map key), or `admit_payment_composition` refuses an accepted `(input_form, admitted_payment_asset, outcome_record_version)` combination.
//!   Decision: fails before or during case admission and surfaces the underlying declaration, missing-chain, or composition refusal unchanged (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `PaymentMemberDeclaration::validate` from [`crate::declaration`], `Caip2ChainId::namespace` from [`protocol_products::intent_and_voucher_forms`], and `admit_payment_composition` from [`crate::acceptance`].
//!   Outcome: returns `Err(PaymentContractViolation::Declaration(error))`, `Err(PaymentContractViolation::MissingChainIdForNamespace { chain_namespace })`, or `Err(PaymentContractViolation::Composition(refusal))`.
//! - `BRANCH-PRODUCER-CONTRACT-UNEXPECTED-FAILURE`:
//!   Condition: `call_payment` returns `Err(error)` for a valid admitted `Fresh` or `ResumeByKey` case built from `params.declaration`'s accepted forms and admitted `CAIP-19` assets, other than a post-dispatch `PaymentDisposition::SettledPostEffectFailure` carrying `PaymentRefusalDetail::ReceiptFormRefusal { expected_slot }`.
//!   Decision: reports producer contract failure with the offending operation, input form, disposition, and refusal detail kind (and flags `ResumeByKeyReturnedUnconsumedInputs` if a `ResumeByKey` error carries unconsumed inputs).
//!   Dependency: `call_payment`, `admit_payment_composition` from [`crate::acceptance`], and `PaymentError` accessors from [`crate::error`].
//!   Outcome: returns `Err(PaymentContractViolation::UnexpectedFailure { .. })` or `Err(PaymentContractViolation::ResumeByKeyReturnedUnconsumedInputs { lock_id })`.
//! - `BRANCH-PRODUCER-CONTRACT-NON-CONFORMING-OUTPUT`:
//!   Condition: `call_payment` refuses a non-conforming settled receipt with `PaymentDisposition::SettledPostEffectFailure` carrying `PaymentRefusalDetail::ReceiptFormRefusal { expected_slot }`, or `call_payment` returns `Ok(output)` whose receipt product decode (`buyer_principal`, `seller_principal`, `entitlement_id`, `payment_asset_id`) fails against `accepted_forms.output_form` or whose receipt fields (`amount`, `buyer_principal`, `seller_principal`, `entitlement_id`, `expiry_window`, `old_interval`, `new_interval`, `refund_trigger`, or `single_use_commit_receipt` carrying `PublicSingleUseMaterialKind::SignedIntent`) disagree with the submitted case.
//!   Decision: reports non-conforming producer output against the acceptance-computed output form naming the expected output form, expected lock ID, and offending `PaymentReceiptSlot` (`LC-05`, `LC-10`, `BS28`).
//!   A `call_payment` refusal passes its `expected_slot` through; a runner-detected disagreement names `BuyerPrincipal` for `buyer_principal`, `SellerPrincipal` for `seller_principal`, `Entitlement` for `entitlement_id`, `PaymentAsset` for `payment_asset_id`, `IntervalTransition` for `old_interval` or `new_interval`, `SignedIntent` for `single_use_commit_receipt`, and `OutputForm` for `amount`, `expiry_window`, or `refund_trigger`, because `PaymentReceiptSlot` holds no slot of their own for those three receipt fields; where several receipt fields disagree, the first in the order named here supplies `offending_slot`, so a disagreement holding its own slot is reported ahead of the shared `OutputForm`.
//!   Dependency: `call_payment`, `PaymentError` accessors from [`crate::error`], `PaymentSettlementOutput` projections from [`crate::declaration`], and `PaymentAssetId::decode_receipt`, `PrincipalId::decode_receipt`, and `EntitlementId::decode_receipt` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(PaymentContractViolation::NonConformingOutput { expected_output_form, expected_lock_id, offending_slot })`.
//! - `BRANCH-PRODUCER-CONTRACT-PASSED`:
//!   Condition: every `(accepted_input_form, admitted_payment_asset, supported_outcome_record_version)` combination passes `admit_payment_composition` (with `Compensable` wiring for `CreateLock` and `Terminal` `Isolated` wiring for `ReleaseOnDelivery` and `RefundOnExpiry`), executes via `call_payment` (seeding provisional locks ahead of `ReleaseOnDelivery` and lapsed or `FreezeCutover` `RefundOnExpiry` whenever a matching `LockCreation` form is declared, plus `ResumeByKey` replay verification), and emits a conforming `PaymentSettlementOutput`.
//!   Decision: aggregates verified input forms, verified output forms, and executed case count into `PaymentProducerContractReport` (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `admit_payment_composition` from [`crate::acceptance`] and `call_payment`.
//!   Outcome: returns `Ok(PaymentProducerContractReport)`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_payment_consumer_contract`):
//! - `BRANCH-CONSUMER-CONTRACT-INVALID-DECLARATION-OR-CHAIN`:
//!   Condition: `params.declaration.validate()` returns `Err(error)`, `params.chain_ids_by_namespace` lacks a declared namespace (or disagrees with its key), or `admit_payment_composition` refuses a valid in-bound accepted form.
//!   Decision: halts contract verification immediately with the declaration, missing-chain, or composition violation (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `PaymentMemberDeclaration::validate` from [`crate::declaration`], `Caip2ChainId::namespace` from [`protocol_products::intent_and_voucher_forms`], and `admit_payment_composition` from [`crate::acceptance`].
//!   Outcome: returns `Err(PaymentContractViolation::Declaration(error))`, `Err(PaymentContractViolation::MissingChainIdForNamespace { chain_namespace })`, or `Err(PaymentContractViolation::Composition(refusal))`.
//! - `BRANCH-CONSUMER-CONTRACT-REFUSAL-OR-RECOVERY-VIOLATION`:
//!   Condition: an accepted at-bound input fails (`UnexpectedFailure`), an unaccepted closed `PaymentInputFormDescriptor`, out-of-bound amount, expiry window, or call deadline, `SponsoredSubsidy` funding (`RO-02`), unbound or mismatched `CAIP-19` payment asset (`BS28`), or malformed slot input succeeds (`UnexpectedAcceptance`), a malformed or invalid accepted-form input fails with a disposition other than `PaymentDisposition::ValueRefusal` (`WrongRefusalDisposition`), or a `Fresh` refusal fails to return move-only `UnconsumedPaymentInputs` matching the submitted `SignedIntentFormDescriptor` (`MissingUnconsumedInputRecovery`).
//!   Decision: fails the consumer contract pinpointing the exact `PaymentConsumerContractCheckKind` and defect (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `admit_payment_composition` from [`crate::acceptance`], `call_payment`, and `PaymentError::into_unconsumed_inputs` from [`crate::error`].
//!   Outcome: returns `Err(PaymentContractViolation::UnexpectedFailure { .. } | UnexpectedAcceptance { .. } | WrongRefusalDisposition { .. } | MissingUnconsumedInputRecovery { .. })`.
//! - `BRANCH-CONSUMER-CONTRACT-PASSED`:
//!   Condition: every accepted form succeeds at its declared bounds (`min_payment_amount`, `max_payment_amount`, `MIN_LOCK_EXPIRY_WINDOW_SECONDS`, `declaration.max_lock_expiry_window_seconds`, `MIN_CALL_DEADLINE_MILLIS`, `declaration.max_call_deadline_millis`), every unaccepted closed descriptor variant is refused, every bound holds at the bound and refuses just outside the bound (`min_payment_amount`, `max_payment_amount`, expiry window, call deadline, `SponsoredSubsidy`, and unbound/mismatched `CAIP-19` payment asset), and every malformed accepted-form input fails with `PaymentDisposition::ValueRefusal` returning `UnconsumedPaymentInputs` intact by move.
//!   Decision: summarizes verified counts in `PaymentConsumerContractReport` (`LC-05`, `LC-10`, `RO-02`, `BS28`).
//!   Dependency: `admit_payment_composition` from [`crate::acceptance`], `call_payment`, and `PaymentError::into_unconsumed_inputs` from [`crate::error`].
//!   Outcome: returns `Ok(PaymentConsumerContractReport)`.

#[cfg(any(test, feature = "test-support"))]
mod contract_case_factory;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_checks;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_malformed;
#[cfg(any(test, feature = "test-support"))]
mod contract_fixtures;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
#[cfg(any(test, feature = "test-support"))]
mod contract_types;
mod dispatch;
mod dispatch_checks;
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
mod test_call_fresh_checks;
#[cfg(test)]
mod test_call_pre_dispatch;
#[cfg(test)]
mod test_contract_runners;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_harness_faults;

#[cfg(any(test, feature = "test-support"))]
pub use self::contract_consumer::run_payment_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::contract_producer::run_payment_producer_contract;
pub use self::dispatch::call_payment;
pub use self::interface::{
    PaymentCallDeps, PaymentCallFn, PaymentCallFuture, PaymentCallParams, PaymentCallReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    PaymentConsumerContractCheckKind, PaymentConsumerContractFuture, PaymentConsumerContractParams,
    PaymentConsumerContractReport, PaymentConsumerContractReturn, PaymentContractViolation,
    PaymentProducerContractFuture, PaymentProducerContractParams, PaymentProducerContractReport,
    PaymentProducerContractReturn, RunPaymentConsumerContractFn, RunPaymentProducerContractFn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PaymentCallDepsOverrides, PaymentCallParamsOverrides, PaymentConsumerContractParamsOverrides,
    PaymentConsumerContractReportOverrides, PaymentProducerContractParamsOverrides,
    PaymentProducerContractReportOverrides, build_payment_call_deps, build_payment_call_params,
    build_payment_consumer_contract_params, build_payment_consumer_contract_report,
    build_payment_producer_contract_params, build_payment_producer_contract_report,
    mock_call_payment,
};
