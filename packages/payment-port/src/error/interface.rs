//! Public closed-set identifiers, family refusal details, boundary-admission and construction errors, and thread-safe [`PaymentError`] types for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;

use crate::declaration::{
    PaymentDeclarationError, PaymentIdentifier, PaymentLockId, PaymentOperationKind,
    UnconsumedPaymentInputs,
};

/// Closed domain identifier typing unknown-spelling and invalid-wire-code refusals across [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentErrorDomain {
    /// Domain of [`PaymentErrorDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`PaymentDisposition`] (`"disposition"`, wire code `2_u8`).
    Disposition,
    /// Domain of [`PaymentReceiptSlot`] (`"receipt_slot"`, wire code `3_u8`).
    ReceiptSlot,
    /// Domain of [`PaymentRefusalDetailKind`] (`"refusal_detail_kind"`, wire code `4_u8`).
    RefusalDetailKind,
    /// Domain of [`PaymentRecoveryAction`] (`"recovery_action"`, wire code `5_u8`).
    RecoveryAction,
}

/// Two-arm boundary admission return type for [`PaymentErrorDomain`].
pub type PaymentErrorDomainAdmissionReturn =
    Result<PaymentErrorDomain, PaymentErrorIdentifierError>;

/// Closed concrete-independent failure disposition across payment lock creation, delivery-gated release, and expiry auto-refund (`LC-05`, `LC-10`, `RO-02`, `XA-04`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05, LC-10, RO-02, XA-04, BS28, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-DISPOSITION-RECOVERABLE, BRANCH-DISPOSITION-SETTLED-POST-EFFECT, BRANCH-DISPOSITION-AMBIGUOUS-IN-FLIGHT
/// // Contract: PaymentDisposition orders four closed variants with wire codes 1..=4, admits canonical spellings and nonzero wire codes while refusing unknown values, allows single-use input recovery on ValueRefusal/PreEffectFailure, and marks reconciliation required solely on AmbiguousInFlightFailure.
/// // Arrange: all four PaymentDisposition variants.
/// // Act: read ALL wire codes, spellings, and BTreeSet order, admit by name and wire code, probe unknown name and zero wire code, and query admits_unconsumed_input_recovery and requires_reconciliation.
/// // Assert: wire codes are [1, 2, 3, 4], spellings are canonical, BTreeSet order equals ALL, known name and wire code round-trip, unknown name and 0_u8 fail closed, and recovery/reconciliation flags match each disposition.
/// use std::collections::BTreeSet;
///
/// use payment_port::error::{
///     PaymentDisposition, PaymentErrorDomain, PaymentErrorIdentifierError,
/// };
///
/// // Arrange
/// let value = PaymentDisposition::ValueRefusal;
/// let pre = PaymentDisposition::PreEffectFailure;
/// let settled = PaymentDisposition::SettledPostEffectFailure;
/// let in_flight = PaymentDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let codes = PaymentDisposition::ALL.map(PaymentDisposition::wire_code);
/// let names = PaymentDisposition::ALL.map(PaymentDisposition::name);
/// let ordered: Vec<PaymentDisposition> = BTreeSet::from(PaymentDisposition::ALL)
///     .into_iter()
///     .collect();
/// let admitted_name = PaymentDisposition::try_from_name(pre.name())?;
/// let admitted_code = PaymentDisposition::try_from_wire_code(in_flight.wire_code())?;
/// let bad_name = PaymentDisposition::try_from_name("unknown");
/// let bad_code = PaymentDisposition::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(codes, [1_u8, 2_u8, 3_u8, 4_u8]);
/// assert_eq!(
///     names,
///     [
///         "value_refusal",
///         "pre_effect_failure",
///         "settled_post_effect_failure",
///         "ambiguous_in_flight_failure",
///     ]
/// );
/// assert_eq!(ordered.as_slice(), &PaymentDisposition::ALL);
/// assert_eq!(admitted_name, pre);
/// assert_eq!(admitted_code, in_flight);
/// assert_eq!(
///     bad_name,
///     Err(PaymentErrorIdentifierError::UnrecognizedName {
///         domain: PaymentErrorDomain::Disposition,
///         unrecognized_name: "unknown".to_owned(),
///     })
/// );
/// assert_eq!(
///     bad_code,
///     Err(PaymentErrorIdentifierError::InvalidWireCode {
///         domain: PaymentErrorDomain::Disposition,
///         wire_code: 0_u8,
///     })
/// );
/// assert!(value.admits_unconsumed_input_recovery() && !value.requires_reconciliation());
/// assert!(pre.admits_unconsumed_input_recovery() && !pre.requires_reconciliation());
/// assert!(!settled.admits_unconsumed_input_recovery() && !settled.requires_reconciliation());
/// assert!(!in_flight.admits_unconsumed_input_recovery() && in_flight.requires_reconciliation());
/// Ok::<(), PaymentErrorIdentifierError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentDisposition {
    /// Payload, balance, asset, or declaration value refusal with zero irreversible settlement effect (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure before any irreversible settlement effect enters durable store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Observed failure recorded after a settlement effect settled (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible payment settlement effect remains in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`PaymentDisposition`].
pub type PaymentDispositionAdmissionReturn =
    Result<PaymentDisposition, PaymentErrorIdentifierError>;

/// Closed boundary product slot identifier for [`PaymentRefusalDetail::ReceiptFormRefusal`] (`LC-05`, `LC-10`, `BS28`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentReceiptSlot {
    /// Input form descriptor slot (`"input_form"`, wire code `1_u8`).
    InputForm,
    /// Output form descriptor slot (`"output_form"`, wire code `2_u8`).
    OutputForm,
    /// `CAIP-19` `bytes64` payment-asset identifier slot (`"payment_asset"`, wire code `3_u8`).
    PaymentAsset,
    /// Buyer principal identifier slot (`"buyer_principal"`, wire code `4_u8`).
    BuyerPrincipal,
    /// Seller principal identifier slot (`"seller_principal"`, wire code `5_u8`).
    SellerPrincipal,
    /// Entitlement identifier slot (`"entitlement"`, wire code `6_u8`).
    Entitlement,
    /// Deployment identifier slot (`"deployment"`, wire code `7_u8`).
    Deployment,
    /// Entitlement interval transition slot (`"interval_transition"`, wire code `8_u8`).
    IntervalTransition,
    /// Delivery statement product slot (`"delivery_statement"`, wire code `9_u8`).
    DeliveryStatement,
    /// Delivery proof product slot (`"delivery_proof"`, wire code `10_u8`).
    DeliveryProof,
    /// Single-use signed-intent product slot (`"signed_intent"`, wire code `11_u8`).
    SignedIntent,
    /// Data-only settlement outcome envelope slot (`"outcome_envelope"`, wire code `12_u8`).
    OutcomeEnvelope,
}

/// Two-arm boundary admission return type for [`PaymentReceiptSlot`].
pub type PaymentReceiptSlotAdmissionReturn =
    Result<PaymentReceiptSlot, PaymentErrorIdentifierError>;

/// Closed kind identifier projecting [`PaymentRefusalDetail`] variants without payloads or text names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentRefusalDetailKind {
    /// Boundary receipt or form conformance check refusal (`"receipt_form_refusal"`, wire code `1_u8`).
    ReceiptFormRefusal,
    /// Requested `PaymentIdentifier` absent from `PaymentCallDeps` (`"unselected_identifier"`, wire code `2_u8`).
    UnselectedIdentifier,
    /// Replayed settled failure backed by data-only `ObservedSettlementOutcome` (`"replayed_failure"`, wire code `3_u8`).
    ReplayedFailure,
    /// Active non-lapsed `FencingToken` lease conflict (`"live_lease_conflict"`, wire code `4_u8`).
    LiveLeaseConflict,
    /// Re-presented `ExecutionStageIdempotencyKey` carrying a conflicting `InputFingerprint` (`"key_payload_mismatch"`, wire code `5_u8`).
    KeyPayloadMismatch,
    /// Single-use settlement output already claimed once (`"already_claimed_single_use_output"`, wire code `6_u8`).
    AlreadyClaimedSingleUseOutput,
    /// Boundary validation refusal propagated from [`crate::declaration`] (`"declaration"`, wire code `7_u8`).
    Declaration,
}

/// Two-arm boundary admission return type for [`PaymentRefusalDetailKind`].
pub type PaymentRefusalDetailKindAdmissionReturn =
    Result<PaymentRefusalDetailKind, PaymentErrorIdentifierError>;

/// Closed safe, concrete-independent recovery guidance rendered on [`PaymentError`] without insecure bypasses (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentRecoveryAction {
    /// Correct malformed input, asset, or declaration form before retrying (`"fix_input_form"`, wire code `1_u8`).
    FixInputForm,
    /// Verify `PaymentIdentifier` selection and member registration (`"verify_member_selection"`, wire code `2_u8`).
    VerifyMemberSelection,
    /// Inspect the settled idempotency outcome without repeating settlement (`"inspect_settled_outcome"`, wire code `3_u8`).
    InspectSettledOutcome,
    /// Wait for the active lease holder to finish or lapse (`"wait_for_active_lease"`, wire code `4_u8`).
    WaitForActiveLease,
    /// Mint a fresh `ExecutionStageIdempotencyKey` for a distinct payload (`"use_fresh_idempotency_key"`, wire code `5_u8`).
    UseFreshIdempotencyKey,
    /// Reconcile the unsettled in-flight lease against external lock state (`"reconcile_in_flight_lease"`, wire code `6_u8`).
    ReconcileInFlightLease,
    /// Recover any returned unconsumed signed intent and retry safely (`"recover_input_and_retry"`, wire code `7_u8`).
    RecoverInputAndRetry,
}

/// Two-arm boundary admission return type for [`PaymentRecoveryAction`].
pub type PaymentRecoveryActionAdmissionReturn =
    Result<PaymentRecoveryAction, PaymentErrorIdentifierError>;

/// Closed family-level refusal detail representing payment failures where no live concrete or adapter member error exists (`LC-05`, `LC-10`, `RO-02`, `XA-04`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05, LC-10, RO-02, BS28, BRANCH-REFUSAL-DETAIL-KIND-PROJECTION, BRANCH-REFUSAL-ADMITS-RECEIPT-FORM, BRANCH-REFUSAL-ADMITS-PRE-EFFECT-ONLY, BRANCH-REFUSAL-ADMITS-RECOVERABLE-ONLY, BRANCH-REFUSAL-ADMITS-SETTLED-POST-EFFECT-ONLY
/// // Contract: PaymentRefusalDetail projects each variant to its closed PaymentRefusalDetailKind and enforces exact disposition compatibility across receipt form, pre-effect, recoverable, and settled refusal categories.
/// // Arrange: ReceiptFormRefusal, LiveLeaseConflict, KeyPayloadMismatch, and AlreadyClaimedSingleUseOutput refusal details.
/// // Act: query kind() and admits_disposition() across every PaymentDisposition variant.
/// // Assert: kind projections match and disposition compatibility holds only for each category's admitted dispositions.
/// use payment_port::error::{
///     PaymentDisposition, PaymentReceiptSlot, PaymentRefusalDetail, PaymentRefusalDetailKind,
/// };
///
/// // Arrange
/// let receipt = PaymentRefusalDetail::ReceiptFormRefusal {
///     expected_slot: PaymentReceiptSlot::PaymentAsset,
/// };
/// let lease = PaymentRefusalDetail::LiveLeaseConflict;
/// let mismatch = PaymentRefusalDetail::KeyPayloadMismatch;
/// let claimed = PaymentRefusalDetail::AlreadyClaimedSingleUseOutput;
///
/// // Act
/// let kinds = [receipt.kind(), lease.kind(), mismatch.kind(), claimed.kind()];
/// let admissions = [&receipt, &lease, &mismatch, &claimed]
///     .map(|detail| PaymentDisposition::ALL.map(|d| detail.admits_disposition(d)));
///
/// // Assert
/// assert_eq!(
///     kinds,
///     [
///         PaymentRefusalDetailKind::ReceiptFormRefusal,
///         PaymentRefusalDetailKind::LiveLeaseConflict,
///         PaymentRefusalDetailKind::KeyPayloadMismatch,
///         PaymentRefusalDetailKind::AlreadyClaimedSingleUseOutput,
///     ]
/// );
/// assert_eq!(
///     admissions,
///     [
///         [true, true, true, true],
///         [false, true, false, false],
///         [true, true, false, false],
///         [false, false, true, false],
///     ]
/// );
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum PaymentRefusalDetail {
    /// Pre-decode boundary form check refusal on a payment input, receipt, or snapshot slot.
    ReceiptFormRefusal { expected_slot: PaymentReceiptSlot },
    /// Requested [`PaymentIdentifier`] absent from `PaymentCallDeps`.
    UnselectedIdentifier { identifier: PaymentIdentifier },
    /// Replayed settled failure carrying strictly data-only [`ObservedSettlementOutcome`] with zero stored error object and zero unconsumed inputs.
    ReplayedFailure { outcome: ObservedSettlementOutcome },
    /// Active non-lapsed `FencingToken` lease held by another execution on the same `ExecutionStageIdempotencyKey`.
    LiveLeaseConflict,
    /// Re-presented `ExecutionStageIdempotencyKey` with a conflicting `InputFingerprint`.
    KeyPayloadMismatch,
    /// Recorded single-use settlement output already claimed once.
    AlreadyClaimedSingleUseOutput,
    /// Unchanged boundary validation refusal propagated from [`crate::declaration`].
    Declaration(PaymentDeclarationError),
}

/// Uniquely owned boundary-admission error for closed-set identifiers in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentErrorIdentifierError {
    /// Boundary text matched no canonical snake-case spelling in `domain`.
    UnrecognizedName {
        domain: PaymentErrorDomain,
        unrecognized_name: String,
    },
    /// Boundary wire code was `0_u8` or outside the declared nonzero range of `domain`.
    InvalidWireCode {
        domain: PaymentErrorDomain,
        wire_code: u8,
    },
}

/// Closed reason classifying why [`PaymentError`] construction refused a disposition, detail, or unconsumed-input combination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentErrorConstructionFailureKind {
    /// Unconsumed single-use inputs were attached to a post-effect or ambiguous in-flight disposition.
    DisallowedUnconsumedInputs { disposition: PaymentDisposition },
    /// Family refusal detail kind is incompatible with the supplied [`PaymentDisposition`].
    IncompatibleDispositionForDetail {
        disposition: PaymentDisposition,
        detail_kind: PaymentRefusalDetailKind,
    },
}

/// Move-only construction refusal returning any supplied [`UnconsumedPaymentInputs`] intact by move when [`PaymentError`] rejects an invalid combination.
pub struct PaymentErrorConstructionError {
    pub(super) kind: PaymentErrorConstructionFailureKind,
    pub(super) unconsumed_inputs: Option<UnconsumedPaymentInputs>,
}

/// Uniquely owned thread-safe opaque concrete or adapter member error source.
pub type PaymentOpaqueMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Two-arm return type for [`PaymentError::try_from_member_source`] and [`PaymentError::try_from_refusal_detail`].
pub type PaymentErrorConstructionReturn = Result<PaymentError, PaymentErrorConstructionError>;

/// Internal two-arm boundary-admission alias shared across identifier lookup helpers.
pub(super) type InternalIdentifierAdmissionReturn<T> = Result<T, PaymentErrorIdentifierError>;

/// Move-only constructor parameters for [`PaymentError::try_from_member_source`].
pub struct PaymentMemberErrorParams {
    pub disposition: PaymentDisposition,
    pub member_id: Option<PaymentIdentifier>,
    pub operation_kind: Option<PaymentOperationKind>,
    pub lock_id: Option<PaymentLockId>,
    pub source: PaymentOpaqueMemberError,
    pub unconsumed_inputs: Option<UnconsumedPaymentInputs>,
}

/// Move-only constructor parameters for [`PaymentError::try_from_refusal_detail`].
pub struct PaymentRefusalErrorParams {
    pub disposition: PaymentDisposition,
    pub member_id: Option<PaymentIdentifier>,
    pub operation_kind: Option<PaymentOperationKind>,
    pub lock_id: Option<PaymentLockId>,
    pub detail: PaymentRefusalDetail,
    pub unconsumed_inputs: Option<UnconsumedPaymentInputs>,
}

/// Move-only recovery split returning extracted [`UnconsumedPaymentInputs`] alongside the triggering [`PaymentError`] intact (`LC-05`, `RO-02`, `XA-04`).
pub struct PaymentErrorRecoverySplit {
    pub error: PaymentError,
    pub unconsumed_inputs: Option<UnconsumedPaymentInputs>,
}

/// Private closed cause distinguishing an opaque concrete/adapter member error from a family-level [`PaymentRefusalDetail`].
pub(super) enum PaymentErrorCause {
    MemberSource(PaymentOpaqueMemberError),
    RefusalDetail(PaymentRefusalDetail),
}

/// Private boxed state of [`PaymentError`] keeping `Result<_, PaymentError>` pointer-sized (`< 128` bytes) with zero `Arc`/`Rc` sharing.
pub(super) struct PaymentErrorState {
    pub(super) disposition: PaymentDisposition,
    pub(super) member_id: Option<PaymentIdentifier>,
    pub(super) operation_kind: Option<PaymentOperationKind>,
    pub(super) lock_id: Option<PaymentLockId>,
    pub(super) cause: PaymentErrorCause,
    pub(super) unconsumed_inputs: Option<UnconsumedPaymentInputs>,
}

/// Uniquely owned thread-safe concrete-independent family error for `payment-port` carrying opaque member sources or closed refusal details and returning unconsumed single-use inputs on pre-effect refusal (`LC-05`, `LC-10`, `RO-02`, `XA-04`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05, LC-10, RO-02, XA-04, BS28, BRANCH-REFUSAL-ERROR-VALID, BRANCH-CAUSE-REFUSAL-DETAIL-ACCESS, BRANCH-RECOVERY-ACTION-MAPPING, BRANCH-SINGLE-USE-RECOVERY-ABSENT, BRANCH-FORMAT-SECRET-FREE-AND-XA04, BRANCH-ERROR-SOURCE-CHAIN
/// // Contract: PaymentError::try_from_refusal_detail constructs a PaymentError carrying a Declaration refusal detail and no member source, maps it to FixInputForm, preserves Declaration via Error::source, and renders secret-free XA-04 Display diagnostics.
/// // Arrange: PaymentRefusalErrorParams with ValueRefusal, Native CreateLock context, and PaymentDeclarationError::ZeroPaymentAmount.
/// // Act: construct PaymentError via try_from_refusal_detail, inspect its cause accessors, recovery_action, Error::source, and Display, and split via extract_unconsumed_inputs.
/// // Assert: has_member_source is false, refusal_detail and refusal_detail_kind name Declaration, recovery_action equals FixInputForm, source downcasts to ZeroPaymentAmount, Display names payment-port and fix_input_form, and split unconsumed_inputs is None.
/// use std::error::Error;
/// use payment_port::declaration::{
///     PaymentDeclarationError, PaymentIdentifier, PaymentOperationKind,
/// };
/// use payment_port::error::{
///     PaymentDisposition, PaymentError, PaymentErrorConstructionError, PaymentRecoveryAction,
///     PaymentRefusalDetail, PaymentRefusalDetailKind, PaymentRefusalErrorParams,
/// };
///
/// // Arrange
/// let params = PaymentRefusalErrorParams {
///     disposition: PaymentDisposition::ValueRefusal,
///     member_id: Some(PaymentIdentifier::Native),
///     operation_kind: Some(PaymentOperationKind::CreateLock),
///     lock_id: None,
///     detail: PaymentRefusalDetail::Declaration(PaymentDeclarationError::ZeroPaymentAmount),
///     unconsumed_inputs: None,
/// };
///
/// // Act
/// let error = PaymentError::try_from_refusal_detail(params)?;
/// let display = format!("{error}");
/// let action = error.recovery_action();
/// let has_member_source = error.has_member_source();
/// let detail = error.refusal_detail().cloned();
/// let detail_kind = error.refusal_detail_kind();
/// let source_match = error
///     .source()
///     .and_then(|src| src.downcast_ref::<PaymentDeclarationError>())
///     == Some(&PaymentDeclarationError::ZeroPaymentAmount);
/// let split = error.extract_unconsumed_inputs();
///
/// // Assert
/// assert!(!has_member_source);
/// assert_eq!(
///     detail,
///     Some(PaymentRefusalDetail::Declaration(
///         PaymentDeclarationError::ZeroPaymentAmount
///     ))
/// );
/// assert_eq!(detail_kind, Some(PaymentRefusalDetailKind::Declaration));
/// assert_eq!(action, PaymentRecoveryAction::FixInputForm);
/// assert!(source_match);
/// assert!(display.contains("payment-port"));
/// assert!(display.contains("fix_input_form"));
/// assert!(split.unconsumed_inputs.is_none());
/// Ok::<(), PaymentErrorConstructionError>(())
/// ```
pub struct PaymentError {
    pub(super) state: Box<PaymentErrorState>,
}
