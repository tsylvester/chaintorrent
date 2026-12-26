//! Public type aliases, closed escalation-reason identifier, four-slot input types, direct outcome union, and move-only error union for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, IdempotencyPrimitiveError, InputFingerprint,
    ObservedSettlementOutcome, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm, IdempotencyStoreDeclarationError,
    IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{IdempotencyStoreError, RecoveredSingleUseInputs};
use idempotency_store_port::port::SettledOutputSlotClaimEntry;

use crate::acceptance::{PaymentCompositionRefusal, PaymentStageFinalityWiring};
use crate::declaration::{
    CheckedPaymentAmount, PaymentDeclarationError, PaymentIdentifier, PaymentInputFormDescriptor,
    PaymentLockId, PaymentLockLifecycleState, PaymentLockStatusSnapshot, PaymentMemberDeclaration,
    PaymentOperationKind, PaymentPlanParams, PaymentSettlementOutput, UnconsumedPaymentInputs,
};
use crate::error::{PaymentError, PaymentReceiptSlot};
use crate::port::IPaymentPort;

/// Shared dynamically dispatchable [`IPaymentPort`] handle stored inside [`PaymentReconcileRegisteredMember`].
pub type SharedPaymentPort = Arc<dyn IPaymentPort>;

/// Deterministic ordered member map keying constructed [`PaymentReconcileRegisteredMember`] entries by [`PaymentIdentifier`].
pub type PaymentReconcileMemberMap = BTreeMap<PaymentIdentifier, PaymentReconcileRegisteredMember>;

/// Direct two-arm boundary admission return type for [`PaymentReconcileEscalationReason::try_from_name`] and [`PaymentReconcileEscalationReason::try_from_wire_code`].
pub type PaymentReconcileIdentifierAdmissionReturn =
    Result<PaymentReconcileEscalationReason, PaymentReconcileError>;

/// Direct two-arm reconciliation return delivering [`PaymentReconcileOutcome`] or [`PaymentReconcileError`] with zero per-function return wrappers (`XA-03`, `LC-05`, `LC-10`, `BS28`).
pub type PaymentReconcileReturn = Result<PaymentReconcileOutcome, PaymentReconcileError>;

/// Heap-allocated sendable future returned by [`super::reconcile_payment_lease`].
pub type PaymentReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = PaymentReconcileReturn> + Send + 'a>>;

/// Standalone reconciliation function pointer signature implemented by [`super::reconcile_payment_lease`].
pub type ReconcilePaymentLeaseFn = for<'a> fn(
    &'a PaymentReconcileDeps,
    PaymentReconcileParams,
    PaymentReconcilePayload,
) -> PaymentReconcileFuture<'a>;

/// Closed identifier classifying unresolvable external payment lock states surfaced for operator escalation without closing unsettled leases (`XA-03`, `LC-05`, `LC-10`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-ESCALATION-REASON-SPELLING, BRANCH-ESCALATION-REASON-WIRE-CODE, BRANCH-ESCALATION-REASON-ADMIT-KNOWN-NAME, BRANCH-ESCALATION-REASON-REFUSE-UNKNOWN-NAME, BRANCH-ESCALATION-REASON-ADMIT-KNOWN-WIRE-CODE, BRANCH-ESCALATION-REASON-REFUSE-UNKNOWN-WIRE-CODE
/// // Contract: PaymentReconcileEscalationReason orders four closed variants with wire codes 1..=4, admits canonical snake-case names and nonzero wire codes, and refuses unknown names and 0/out-of-range wire codes.
/// // Arrange: all four PaymentReconcileEscalationReason variants in ALL, plus invalid name "unknown" and wire codes 0 and 5.
/// // Act: inspect ALL order against BTreeSet, read name() and wire_code(), round-trip try_from_name/try_from_wire_code, and probe invalid inputs.
/// // Assert: BTreeSet iteration equals ALL, wire codes are [1, 2, 3, 4], known inputs round-trip identically, and invalid inputs return UnknownEscalationReasonName and UnknownEscalationReasonWireCode.
/// use std::collections::BTreeSet;
///
/// use payment_port::reconcile::{PaymentReconcileError, PaymentReconcileEscalationReason};
///
/// // Arrange
/// let all = PaymentReconcileEscalationReason::ALL;
///
/// // Act
/// let ordered: Vec<PaymentReconcileEscalationReason> =
///     BTreeSet::from(all).into_iter().collect();
/// let codes = all.map(PaymentReconcileEscalationReason::wire_code);
/// let names = all.map(PaymentReconcileEscalationReason::name);
/// let by_name = PaymentReconcileEscalationReason::try_from_name("settlement_tier_below_minimum")?;
/// let by_code = PaymentReconcileEscalationReason::try_from_wire_code(4_u8)?;
/// let bad_name = PaymentReconcileEscalationReason::try_from_name("unknown");
/// let bad_zero = PaymentReconcileEscalationReason::try_from_wire_code(0_u8);
/// let bad_high = PaymentReconcileEscalationReason::try_from_wire_code(5_u8);
///
/// // Assert
/// assert_eq!(ordered.as_slice(), &all);
/// assert_eq!(codes, [1_u8, 2_u8, 3_u8, 4_u8]);
/// assert_eq!(
///     names,
///     [
///         "lock_attributes_contradict_plan",
///         "settlement_tier_below_minimum",
///         "external_state_advanced_past_lock",
///         "precondition_lock_absent",
///     ]
/// );
/// assert_eq!(by_name, PaymentReconcileEscalationReason::SettlementTierBelowMinimum);
/// assert_eq!(by_code, PaymentReconcileEscalationReason::PreconditionLockAbsent);
/// assert_eq!(
///     bad_name,
///     Err(PaymentReconcileError::UnknownEscalationReasonName {
///         unrecognized_name: "unknown".to_owned(),
///     })
/// );
/// assert_eq!(
///     bad_zero,
///     Err(PaymentReconcileError::UnknownEscalationReasonWireCode { wire_code: 0_u8 })
/// );
/// assert_eq!(
///     bad_high,
///     Err(PaymentReconcileError::UnknownEscalationReasonWireCode { wire_code: 5_u8 })
/// );
/// # Ok::<(), PaymentReconcileError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentReconcileEscalationReason {
    /// Observed external lock disagrees with plan asset, checked amount bounds, declared amount, or lock expiry ceiling (`"lock_attributes_contradict_plan"`, wire code `1_u8`).
    LockAttributesContradictPlan,
    /// Observed external lock matches plan attributes, but its `settled_tier` fails `minimum_settlement_tier` (`"settlement_tier_below_minimum"`, wire code `2_u8`).
    SettlementTierBelowMinimum,
    /// `CreateLock` observed a terminal external lock (`ReleasedToSeller` or `RefundedToBuyer`) ahead of store settlement (`"external_state_advanced_past_lock"`, wire code `3_u8`).
    ExternalStateAdvancedPastLock,
    /// `ReleaseOnDelivery` or `RefundOnExpiry` observed `PaymentLockLifecycleState::Absent` externally (`"precondition_lock_absent"`, wire code `4_u8`).
    PreconditionLockAbsent,
}

/// Registered `payment-port` member pairing its validated [`PaymentMemberDeclaration`] with its dynamically dispatchable [`SharedPaymentPort`] handle (`XA-03`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BS28@v2, BRANCH-FORMAT-SECRET-FREE-AND-ERROR-SOURCE
/// // Contract: PaymentReconcileRegisteredMember formats declaration metadata alone via Debug without requiring Debug on dyn IPaymentPort or leaking private adapter state.
/// // Arrange: a non-Debug IPaymentPort implementer holding a private sentinel string wrapped with a Native PaymentMemberDeclaration.
/// // Act: format PaymentReconcileRegisteredMember via std::fmt::Debug.
/// // Assert: output names PaymentReconcileRegisteredMember and Native while omitting the private adapter sentinel string.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
///
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use payment_port::declaration::{
///     PaymentCallPayload, PaymentCrashRepetitionPolicy, PaymentDeclarationError,
///     PaymentFinalityMode, PaymentIdentifier, PaymentInputFormDescriptor,
///     PaymentLockStatusQuery, PaymentMemberDeclaration, PaymentOperationKind,
/// };
/// use payment_port::error::{
///     PaymentDisposition, PaymentError, PaymentRefusalDetail, PaymentRefusalErrorParams,
/// };
/// use payment_port::port::{
///     IPaymentPort, PaymentPortInvokeFuture, PaymentPortLockStatusFuture, PaymentPortParams,
/// };
/// use payment_port::reconcile::PaymentReconcileRegisteredMember;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides, EntitlementIdFormDescriptor,
///     PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor, PaymentAssetIdView,
///     PaymentAssetKindIdentifier, PrincipalIdFormDescriptor, SettlementTierIdentifier,
///     build_caip19_payment_asset_view, build_payment_asset_id,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, SignedIntentFormDescriptor,
/// };
///
/// struct OpaquePaymentAdapter {
///     private_sentinel: &'static str,
/// }
///
/// impl IPaymentPort for OpaquePaymentAdapter {
///     fn invoke<'a>(
///         &'a self,
///         _params: PaymentPortParams,
///         _payload: PaymentCallPayload,
///     ) -> PaymentPortInvokeFuture<'a> {
///         let _ = self.private_sentinel;
///         Box::pin(async {
///             match PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
///                 disposition: PaymentDisposition::PreEffectFailure,
///                 member_id: None,
///                 operation_kind: None,
///                 lock_id: None,
///                 detail: PaymentRefusalDetail::Declaration(
///                     PaymentDeclarationError::ZeroPaymentAmount,
///                 ),
///                 unconsumed_inputs: None,
///             }) {
///                 Ok(err) => Err(err),
///                 Err(build_err) => Err(PaymentError::try_from_member_source(
///                     payment_port::error::PaymentMemberErrorParams {
///                         disposition: PaymentDisposition::PreEffectFailure,
///                         member_id: None,
///                         operation_kind: None,
///                         lock_id: None,
///                         source: Box::new(build_err),
///                         unconsumed_inputs: None,
///                     },
///                 )
///                 .unwrap_or_else(|_| std::process::abort())),
///             }
///         })
///     }
///
///     fn inspect_lock_status<'a>(
///         &'a self,
///         _params: PaymentPortParams,
///         _payload: PaymentLockStatusQuery,
///     ) -> PaymentPortLockStatusFuture<'a> {
///         let _ = self.private_sentinel;
///         Box::pin(async {
///             match PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
///                 disposition: PaymentDisposition::PreEffectFailure,
///                 member_id: None,
///                 operation_kind: None,
///                 lock_id: None,
///                 detail: PaymentRefusalDetail::Declaration(
///                     PaymentDeclarationError::ZeroPaymentAmount,
///                 ),
///                 unconsumed_inputs: None,
///             }) {
///                 Ok(err) => Err(err),
///                 Err(build_err) => Err(PaymentError::try_from_member_source(
///                     payment_port::error::PaymentMemberErrorParams {
///                         disposition: PaymentDisposition::PreEffectFailure,
///                         member_id: None,
///                         operation_kind: None,
///                         lock_id: None,
///                         source: Box::new(build_err),
///                         unconsumed_inputs: None,
///                     },
///                 )
///                 .unwrap_or_else(|_| std::process::abort())),
///             }
///         })
///     }
/// }
///
/// // Arrange
/// let asset_key = [0x71_u8; BYTES64_IDENTIFIER_BYTES];
/// let asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
///     form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
///     view: Some(PaymentAssetIdView::Caip19Native(build_caip19_payment_asset_view(
///         Caip19PaymentAssetViewOverrides {
///             asset_kind: Some(PaymentAssetKindIdentifier::Native),
///             asset_id: Some(asset_key),
///             caip19_asset_type: Some("eip155:8453/slip44:60".to_owned()),
///         },
///     ))),
/// });
/// let input_form = PaymentInputFormDescriptor::LockCreation {
///     payment_identifier: PaymentIdentifier::Native,
///     chain_namespace: Caip2ChainNamespace::Eip155,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
///     payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     minimum_settlement_tier: SettlementTierIdentifier::Soft,
/// };
/// let declaration = PaymentMemberDeclaration {
///     member_id: PaymentIdentifier::Native,
///     supported_chain_namespaces: BTreeSet::from([Caip2ChainNamespace::Eip155]),
///     accepted_input_forms: BTreeSet::from([input_form]),
///     emitted_output_forms: BTreeSet::from([
///         input_form.expected_output_form(SettlementOutcomeRecordVersion::V1),
///     ]),
///     admitted_payment_assets: BTreeMap::from([(asset_key, asset)]),
///     finality_by_operation: BTreeMap::from([
///         (PaymentOperationKind::CreateLock, PaymentFinalityMode::Compensable),
///         (PaymentOperationKind::ReleaseOnDelivery, PaymentFinalityMode::Terminal),
///         (PaymentOperationKind::RefundOnExpiry, PaymentFinalityMode::Terminal),
///     ]),
///     crash_repetition_by_operation: BTreeMap::from([(
///         PaymentOperationKind::CreateLock,
///         PaymentCrashRepetitionPolicy::ReconcileByKey,
///     )]),
///     performs_irreversible_effect: true,
///     can_raise_post_admission_refusal: true,
///     refusal_can_follow_own_effect: false,
///     supported_outcome_record_versions: BTreeSet::from([SettlementOutcomeRecordVersion::V1]),
///     max_lock_expiry_window_seconds: 3_600,
///     max_call_deadline_millis: 5_000,
/// };
/// let member = PaymentReconcileRegisteredMember {
///     declaration,
///     port: Arc::new(OpaquePaymentAdapter {
///         private_sentinel: "PAYMENT_ADAPTER_SECRET_SENTINEL_99AA",
///     }),
/// };
///
/// // Act
/// let rendered = format!("{member:?}");
///
/// // Assert
/// assert!(rendered.contains("PaymentReconcileRegisteredMember"));
/// assert!(rendered.contains("Native"));
/// assert!(!rendered.contains("PAYMENT_ADAPTER_SECRET_SENTINEL_99AA"));
/// ```
#[derive(Clone)]
pub struct PaymentReconcileRegisteredMember {
    /// Selected `payment-port` member declaration governing supported namespaces, forms, admitted `CAIP-19` assets, finality, crash policy, and bounds.
    pub declaration: PaymentMemberDeclaration,
    /// Shared dynamically dispatchable [`IPaymentPort`] handle.
    pub port: SharedPaymentPort,
}

/// Collaborator dependency table for [`super::reconcile_payment_lease`] holding solely constructed `IPaymentPort` member entries and `idempotency-store-port/call` dependencies (`XA-03`, `BS28`).
#[derive(Clone, Debug)]
pub struct PaymentReconcileDeps {
    /// Ordered map of registered `payment-port` members keyed by [`PaymentIdentifier`].
    pub payment_members: PaymentReconcileMemberMap,
    /// Durable idempotency-store family-call dependency table from [`idempotency_store_port::call`].
    pub idempotency_store: IdempotencyStoreCallDeps,
}

/// Admitted stage plan parameters, checked amount bounds, finality wiring, holder-scoped store call parameters, and expected multi-use outcome form for [`super::reconcile_payment_lease`] (`XA-03`, `LC-05`, `LC-10`, `BS28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentReconcileParams {
    /// Fold-admitted `payment-port` stage plan parameters.
    pub payment_plan_params: PaymentPlanParams,
    /// Inclusive minimum positive minor-unit payment amount bound (`LC-10`).
    pub min_payment_amount: CheckedPaymentAmount,
    /// Inclusive maximum positive minor-unit payment amount bound (`LC-10`).
    pub max_payment_amount: CheckedPaymentAmount,
    /// DAG finality wiring and downstream refusal ordering posture (`LC-05`, `LC-10`).
    pub finality_wiring: PaymentStageFinalityWiring,
    /// Holder-scoped durable idempotency-store call parameters from [`idempotency_store_port::call`].
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Expected multi-use `OutputProducts` settlement outcome record form from [`idempotency_store_port::declaration`].
    pub expected_outcome_form: IdempotencyOutcomeRecordForm,
}

/// Key-only reconciliation payload carrying a narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`], enclosing `run_key`, lock identifier, form descriptor, optional amount/fingerprint expectations, and caller-injected timestamps with zero re-supplied single-use `SignedIntentProduct` bytes (`XA-03`, `LC-05`, `LC-10`, `BS28`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentReconcilePayload {
    /// Narrowed non-`SagaRun` execution stage idempotency key (`ExecutionStageIdempotencyKey`).
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Enclosing run-level [`StageIdempotencyKey`] for `IdempotencyCallExecutionContext`.
    pub run_key: StageIdempotencyKey,
    /// Validated non-zero `bytes64` payment lock identifier.
    pub lock_id: PaymentLockId,
    /// Closed bounded payment input form descriptor governing the reconciled stage.
    pub input_form: PaymentInputFormDescriptor,
    /// Optional fixed-price or expected positive minor-unit payment amount.
    pub declared_amount: Option<CheckedPaymentAmount>,
    /// Optional expected composite [`InputFingerprint`] verified during `ResumeStageByKey`.
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Caller-injected observation timestamp in Unix seconds (`>= 1`).
    pub observed_at_unix_seconds: u64,
    /// Caller-injected reconciliation start timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS` and `>= execution_key.issued_at_unix_millis()`).
    pub reconciled_at_unix_millis: u64,
}

/// Already-settled `OutputProducts` replay outcome returned when `ResumeStageByKey` finds a settled stage record without invoking [`IPaymentPort`] (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentReconcileReplayOutcome {
    /// Target payment lock identifier.
    pub lock_id: PaymentLockId,
    /// Reconciled payment operation kind.
    pub operation_kind: PaymentOperationKind,
    /// Already-settled data-only `OutputProducts` [`IdempotencyOutcomeRecord`].
    pub outcome_record: IdempotencyOutcomeRecord,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Per-slot claim statuses aligned with `outcome_record.output_slot_declarations()`.
    pub output_slot_statuses: Vec<SettledOutputSlotClaimEntry>,
}

/// Settled payment reconciliation output persisted into `idempotency-store-port/call` under the reclaimed [`FencingToken`] (`XA-03`, `LC-05`, `LC-10`, `BS28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentReconcileSettledOutput {
    /// Conformant [`PaymentSettlementOutput`] emitted by [`IPaymentPort::invoke`].
    pub settlement_output: PaymentSettlementOutput,
    /// Observed external [`PaymentLockStatusSnapshot`] driving reconciliation.
    pub observed_snapshot: PaymentLockStatusSnapshot,
    /// Authoritative [`FencingToken`] under which the outcome settled in the idempotency store.
    pub settled_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded by this reconciliation.
    pub previous_lapsed_token: FencingToken,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// `true` when external state had already reached the operation's target state; `false` when re-executed under `ReconcileByKey`.
    pub resumed_from_existing_external_state: bool,
}

/// Move-only settled observed-failure outcome persisting a strictly data-only [`ObservedSettlementOutcome`] and moving any single conformant custodied [`UnconsumedPaymentInputs`] out once on `NoEffectObserved` (`XA-03`, `LC-05`, `LC-10`).
pub struct PaymentReconcileObservedFailure {
    /// Target payment lock identifier.
    pub lock_id: PaymentLockId,
    /// Reconciled payment operation kind.
    pub operation_kind: PaymentOperationKind,
    /// Observed external [`PaymentLockStatusSnapshot`] driving reconciliation.
    pub observed_snapshot: PaymentLockStatusSnapshot,
    /// Strictly data-only [`ObservedSettlementOutcome`] persisted in the idempotency store.
    pub observed_settlement: ObservedSettlementOutcome,
    /// Prior lapsed [`FencingToken`] superseded by this reconciliation.
    pub previous_lapsed_token: FencingToken,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Single-use `SignedIntentProduct` recovered once by move on `NoEffectObserved` when present; `None` otherwise.
    pub recovered_inputs: Option<UnconsumedPaymentInputs>,
}

/// Structured operator-escalation outcome returned when external lock state cannot be resolved automatically without falsely closing the unsettled lease (`XA-03`, `LC-05`, `LC-10`, `BS28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentReconcileEscalation {
    /// Target payment lock identifier.
    pub lock_id: PaymentLockId,
    /// Reconciled payment operation kind.
    pub operation_kind: PaymentOperationKind,
    /// Closed [`PaymentReconcileEscalationReason`] classifying why automatic resolution stopped.
    pub reason: PaymentReconcileEscalationReason,
    /// Observed external [`PaymentLockStatusSnapshot`] motivating operator escalation.
    pub observed_snapshot: PaymentLockStatusSnapshot,
    /// Active reclaimed [`FencingToken`] left unsettled in the idempotency store.
    pub active_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded during lease reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Active reclaimed lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
}

/// Direct `Ok` outcome union returned by [`super::reconcile_payment_lease`] (`XA-03`, `LC-05`, `LC-10`, `BS28`).
pub enum PaymentReconcileOutcome {
    /// Stage already settled in durable store custody; returned without calling [`IPaymentPort`].
    AlreadySettledReplay(Box<PaymentReconcileReplayOutcome>),
    /// Conformant [`PaymentSettlementOutput`] settled in `idempotency-store-port/call` under the reclaimed [`FencingToken`].
    ReconciledOutput(Box<PaymentReconcileSettledOutput>),
    /// Strictly data-only `ObservedServiceSettlement` persisted under the reclaimed [`FencingToken`], moving any single conformant custodied intent out once on `NoEffectObserved`.
    SettledObservedFailure(Box<PaymentReconcileObservedFailure>),
    /// Unresolvable external lock state surfaced for operator escalation while leaving the unsettled lease intact.
    EscalationRequired(Box<PaymentReconcileEscalation>),
}

/// Move-only, uniquely owned, thread-safe direct `Err` union returned by [`super::reconcile_payment_lease`] and [`PaymentReconcileEscalationReason`] boundary admissions (`XA-03`, `LC-05`, `LC-10`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-FORMAT-SECRET-FREE-AND-ERROR-SOURCE
/// // Contract: PaymentReconcileError delegates Error::source to carried callee errors while returning None on owned variants, and formats secret-free Display diagnostics.
/// // Arrange: one PaymentPort error carrying a custom opaque member error and one owned UnselectedMember error.
/// // Act: inspect Error::source downcasting, Display text, and outer equality on both errors.
/// // Assert: PaymentPort exposes the PaymentError and its downcastable opaque member source, UnselectedMember returns None from source() and mentions "native", and distinct errors compare unequal.
/// use std::error::Error;
/// use std::fmt::{Display, Formatter};
///
/// use payment_port::declaration::{PaymentIdentifier, PaymentOperationKind};
/// use payment_port::error::{PaymentDisposition, PaymentError, PaymentMemberErrorParams};
/// use payment_port::reconcile::PaymentReconcileError;
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct ExampleRpcTimeout(&'static str);
///
/// impl Display for ExampleRpcTimeout {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         write!(f, "rpc-timeout({})", self.0)
///     }
/// }
///
/// impl Error for ExampleRpcTimeout {}
///
/// // Arrange
/// let port_error = PaymentError::try_from_member_source(PaymentMemberErrorParams {
///     disposition: PaymentDisposition::AmbiguousInFlightFailure,
///     member_id: Some(PaymentIdentifier::Native),
///     operation_kind: Some(PaymentOperationKind::CreateLock),
///     lock_id: None,
///     source: Box::new(ExampleRpcTimeout("base-rpc")),
///     unconsumed_inputs: None,
/// })?;
/// let wrapped = PaymentReconcileError::PaymentPort(Box::new(port_error));
/// let unselected = PaymentReconcileError::UnselectedMember {
///     identifier: PaymentIdentifier::Native,
/// };
///
/// // Act
/// let inner_payment = wrapped
///     .source()
///     .and_then(|src| src.downcast_ref::<PaymentError>());
/// let opaque = inner_payment.and_then(|err| err.downcast_member_source::<ExampleRpcTimeout>());
/// let unselected_source = unselected.source();
/// let unselected_display = unselected.to_string();
///
/// // Assert
/// assert_eq!(opaque, Some(&ExampleRpcTimeout("base-rpc")));
/// assert!(unselected_source.is_none());
/// assert!(unselected_display.contains("native"));
/// assert_ne!(wrapped, unselected);
/// # Ok::<(), Box<dyn Error>>(())
/// ```
pub enum PaymentReconcileError {
    /// Propagated [`PaymentError`] preserved unchanged for opaque member-source downcasting.
    PaymentPort(Box<PaymentError>),
    /// Propagated [`IdempotencyStoreError`] preserved unchanged for opaque store member-source downcasting.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Propagated pre-dispatch [`PaymentCompositionRefusal`] from [`crate::acceptance::admit_payment_composition`].
    CompositionRefusal(Box<PaymentCompositionRefusal>),
    /// Propagated [`PaymentDeclarationError`] from [`crate::declaration`].
    Declaration(PaymentDeclarationError),
    /// Propagated [`IdempotencyPrimitiveError`] from [`boundary_wrappers::idempotency_primitives`].
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Propagated [`IdempotencyStoreDeclarationError`] from [`idempotency_store_port::declaration`].
    IdempotencyDeclaration(IdempotencyStoreDeclarationError),
    /// Boundary text did not match any canonical [`PaymentReconcileEscalationReason`] spelling.
    UnknownEscalationReasonName {
        /// Unrecognized boundary spelling string.
        unrecognized_name: String,
    },
    /// Boundary wire code was `0_u8` or outside `1_u8..=4_u8`.
    UnknownEscalationReasonWireCode {
        /// Rejected boundary wire code.
        wire_code: u8,
    },
    /// Planned `PaymentIdentifier` was absent or miskeyed in `PaymentReconcileDeps::payment_members`.
    UnselectedMember {
        /// Missing or miskeyed payment family member identifier.
        identifier: PaymentIdentifier,
    },
    /// Caller clock timestamps were zero or causally preceded `execution_key.issued_at_unix_millis()`.
    InvalidReconcileTimestamp {
        /// Caller-supplied observation timestamp in Unix seconds.
        observed_at_unix_seconds: u64,
        /// Caller-supplied reconciliation timestamp in Unix milliseconds.
        reconciled_at_unix_millis: u64,
        /// Stage execution key issue timestamp in Unix milliseconds.
        key_issued_at_unix_millis: u64,
    },
    /// Expected outcome record form was non-`OutputProducts`, version-incompatible, or declared single-use output slots.
    InvalidExpectedOutcomeForm {
        /// Stage plan's expected [`SettlementOutcomeRecordVersion`].
        expected_version: SettlementOutcomeRecordVersion,
    },
    /// Exhaustive fail-closed mismatch on `IdempotencyStoreOutput` variant returned by `call_idempotency_store`.
    StoreOutputArmMismatch {
        /// Expected idempotency-store operation kind.
        expected_operation: IdempotencyStoreOperationKind,
        /// Actual operation kind projected from the received `IdempotencyStoreOutput` variant.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Structurally malformed or non-`CAIP-19` adapter [`PaymentLockStatusSnapshot`].
    MalformedLockSnapshot {
        /// Expected target payment lock identifier.
        lock_id: PaymentLockId,
        /// Lifecycle state reported by the malformed snapshot.
        lifecycle_state: PaymentLockLifecycleState,
        /// First failing snapshot receipt slot (`OutputForm` or `PaymentAsset`).
        rejected_slot: PaymentReceiptSlot,
    },
    /// Adapter [`PaymentSettlementOutput`] failed output-form, lock-id, lifecycle-state, or outcome-envelope conformance checks ahead of store settlement.
    NonConformantSettlementOutput {
        /// Expected target payment lock identifier.
        lock_id: PaymentLockId,
        /// Failing settlement receipt slot (`OutputForm` or `OutcomeEnvelope`).
        rejected_slot: PaymentReceiptSlot,
    },
    /// `SettleStageOutcome` returned non-conformant `released_unconsumed_inputs`, preserved intact by move without dropping any single-use wrapper.
    NonConformantReleasedCustody {
        /// Target payment lock identifier.
        lock_id: PaymentLockId,
        /// Move-only [`RecoveredSingleUseInputs`] preserved intact by move.
        released_inputs: Box<RecoveredSingleUseInputs>,
    },
}
