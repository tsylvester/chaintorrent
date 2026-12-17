//! Narrowed replay failure-disposition identifier, closed typed failure sum, and infallible constructor parameters for [`super::OperatorEscalationError::new`].

use boundary_wrappers::idempotency_primitives::{ObservedSettlementOutcome, StageIdempotencyKey};

use crate::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationIdentifier, OperatorEscalationInputSlot, OperatorRecoveryAction,
};

use super::interface::{OpaqueOperatorEscalationMemberError, OperatorEscalationDisposition};

/// Narrowed closed failure-disposition subset admitted on [`OperatorEscalationTypedFailure::ReplayedFailure`] and [`OperatorEscalationTypedFailure::AlreadyClaimedSingleUseOutput`] (`XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-REPLAY-DISPOSITION-NAME-AND-WIDENING, BRANCH-CLOSED-SET-ORDER
/// // Contract: OperatorEscalationReplayDisposition exposes strictly ascending ALL, canonical snake-case spellings, and total infallible widening into OperatorEscalationDisposition preserving spelling identity.
/// // Arrange: OperatorEscalationReplayDisposition::ALL.
/// // Act: inspect name() and into_disposition() across ALL and compare adjacent elements under Ord.
/// // Assert: spellings equal ["value_refusal", "settled_post_effect_failure"], widened dispositions equal [ValueRefusal, SettledPostEffectFailure] with matching spellings, and ALL[0] < ALL[1].
/// use operator_escalation_port::error::{
///     OperatorEscalationDisposition, OperatorEscalationReplayDisposition,
/// };
///
/// // Arrange
/// let all = OperatorEscalationReplayDisposition::ALL;
///
/// // Act
/// let spellings = all.map(OperatorEscalationReplayDisposition::name);
/// let widened = all.map(OperatorEscalationReplayDisposition::into_disposition);
///
/// // Assert
/// assert_eq!(spellings, ["value_refusal", "settled_post_effect_failure"]);
/// assert_eq!(
///     widened,
///     [
///         OperatorEscalationDisposition::ValueRefusal,
///         OperatorEscalationDisposition::SettledPostEffectFailure,
///     ]
/// );
/// assert_eq!(widened.map(OperatorEscalationDisposition::name), spellings);
/// assert!(all[0] < all[1]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationReplayDisposition {
    /// Deterministic value or replay refusal with zero new irreversible effect (`"value_refusal"`).
    ValueRefusal,
    /// Replayed or already-claimed failure classified after settlement (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
}

/// Closed typed failure sum whose arms admit exclusively valid `(disposition, cause, member_identifier)` combinations for [`super::OperatorEscalationError::new`] (`!Clone`, `Send + Sync + 'static`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-TYPED-FAILURE-DEBUG-SECRET-FREE, BRANCH-TYPED-FAILURE-OUTER-EQUALITY
/// // Contract: OperatorEscalationTypedFailure formats MemberSource Debug output with the fixed "<opaque_member_source>" sentinel without formatting boxed payloads, formats refusal arms structurally, and implements outer equality over non-opaque fields.
/// // Arrange: two MemberSource failures carrying distinct concrete errors under matching (disposition, member_identifier) and one UnselectedIdentifier failure.
/// // Act: format MemberSource and UnselectedIdentifier via Debug and compare same-arm and cross-arm values via PartialEq.
/// // Assert: MemberSource Debug includes "<opaque_member_source>" and omits untrusted inner text, UnselectedIdentifier Debug includes structural field text, matching MemberSource failures compare outer-equal, and distinct arms compare unequal.
/// use operator_escalation_port::declaration::{
///     OperatorEscalationDeclarationError, OperatorEscalationDomain,
///     OperatorEscalationIdentifier,
/// };
/// use operator_escalation_port::error::{
///     OperatorEscalationDisposition, OperatorEscalationTypedFailure,
/// };
///
/// // Arrange
/// let first_member = OperatorEscalationTypedFailure::MemberSource {
///     disposition: OperatorEscalationDisposition::PreEffectFailure,
///     source: Box::new(OperatorEscalationDeclarationError::UnknownIdentifierName {
///         domain: OperatorEscalationDomain::RecoveryAction,
///         unrecognized_name: "RAW_UNTRUSTED_TYPED_FAILURE_TEXT".to_owned(),
///     }),
///     member_identifier: Some(OperatorEscalationIdentifier::Ipc),
/// };
/// let second_member = OperatorEscalationTypedFailure::MemberSource {
///     disposition: OperatorEscalationDisposition::PreEffectFailure,
///     source: Box::new(OperatorEscalationDeclarationError::EmptyAcceptedAlertForms),
///     member_identifier: Some(OperatorEscalationIdentifier::Ipc),
/// };
/// let unselected = OperatorEscalationTypedFailure::UnselectedIdentifier {
///     identifier: OperatorEscalationIdentifier::Ipc,
/// };
///
/// // Act
/// let member_debug = format!("{first_member:?}");
/// let unselected_debug = format!("{unselected:?}");
///
/// // Assert
/// assert!(member_debug.contains("<opaque_member_source>"));
/// assert!(!member_debug.contains("RAW_UNTRUSTED_TYPED_FAILURE_TEXT"));
/// assert!(unselected_debug.contains("UnselectedIdentifier"));
/// assert_eq!(first_member, second_member);
/// assert_ne!(first_member, unselected);
/// ```
pub enum OperatorEscalationTypedFailure {
    /// Live concrete or adapter member error paired with any [`OperatorEscalationDisposition`] and optional active member attribution.
    MemberSource {
        /// Concrete-independent failure disposition.
        disposition: OperatorEscalationDisposition,
        /// Uniquely owned opaque member error carried unchanged without `Arc` or `Rc`.
        source: OpaqueOperatorEscalationMemberError,
        /// Optional member identifier active when the failure occurred.
        member_identifier: Option<OperatorEscalationIdentifier>,
    },
    /// Input alert product form was refused for `expected_slot` (fixing `ValueRefusal`).
    ReceiptFormRefusal {
        /// Closed input slot rejecting `received_form`.
        expected_slot: OperatorEscalationInputSlot,
        /// Closed alert form descriptor carried on the rejected product.
        received_form: OperatorEscalationAlertFormDescriptor,
        /// Optional member identifier active when the refusal occurred.
        member_identifier: Option<OperatorEscalationIdentifier>,
    },
    /// Requested member `identifier` was not selected in the admitted plan (fixing `PreEffectFailure` and `member_identifier: None`).
    UnselectedIdentifier {
        /// Unselected [`OperatorEscalationIdentifier`].
        identifier: OperatorEscalationIdentifier,
    },
    /// Durable idempotency store replayed a settled observed-failure record carrying zero stored errors or codes.
    ReplayedFailure {
        /// Narrowed replay failure disposition (`ValueRefusal` or `SettledPostEffectFailure`).
        disposition: OperatorEscalationReplayDisposition,
        /// Narrowed lease-fenced data-only [`ObservedSettlementOutcome`].
        outcome: ObservedSettlementOutcome,
        /// Optional member identifier active when the replay refusal occurred.
        member_identifier: Option<OperatorEscalationIdentifier>,
    },
    /// Durable idempotency store reported an active non-lapsed lease conflict (fixing `PreEffectFailure`).
    LiveLeaseConflict {
        /// Optional member identifier active when the lease conflict occurred.
        member_identifier: Option<OperatorEscalationIdentifier>,
    },
    /// Replayed idempotency key presented a diverging input payload fingerprint (fixing `ValueRefusal`).
    KeyPayloadMismatch {
        /// Optional member identifier active when the key-payload mismatch occurred.
        member_identifier: Option<OperatorEscalationIdentifier>,
    },
    /// Settled single-use output slot was already claimed and erased.
    AlreadyClaimedSingleUseOutput {
        /// Narrowed replay failure disposition (`ValueRefusal` or `SettledPostEffectFailure`).
        disposition: OperatorEscalationReplayDisposition,
        /// Optional member identifier active when the duplicate claim occurred.
        member_identifier: Option<OperatorEscalationIdentifier>,
    },
}

/// Owned infallible constructor parameters consumed by [`super::OperatorEscalationError::new`] (`!Clone`, `Send + Sync + 'static`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-ERROR-NEW
/// // Contract: OperatorEscalationError::new infallibly constructs an OperatorEscalationError from OperatorEscalationErrorParams with zero runtime checks while enforcing disposition, refusal-detail, and unselected-member invariants by construction.
/// // Arrange: OperatorEscalationErrorParams carrying OperatorEscalationTypedFailure::UnselectedIdentifier { identifier: Ipc }.
/// // Act: construct OperatorEscalationError::new(params) and inspect its sealed properties.
/// // Assert: disposition equals PreEffectFailure, refusal_detail equals Some(&UnselectedIdentifier { identifier: Ipc }), member_identifier equals None, degraded_dependency equals LocalIpcChannel, and recovery_action equals RunGuidedRepair.
/// use operator_escalation_port::declaration::{
///     DegradedDependencyKind, EscalatedCapabilityKind, OperatorEscalationIdentifier,
///     OperatorRecoveryAction,
/// };
/// use operator_escalation_port::error::{
///     OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
///     OperatorEscalationRefusalDetail, OperatorEscalationTypedFailure,
/// };
///
/// // Arrange
/// let params = OperatorEscalationErrorParams {
///     failure: OperatorEscalationTypedFailure::UnselectedIdentifier {
///         identifier: OperatorEscalationIdentifier::Ipc,
///     },
///     degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///     idempotency_key: None,
///     escalated_capability: Some(EscalatedCapabilityKind::ServiceLifecycle),
/// };
///
/// // Act
/// let error = OperatorEscalationError::new(params);
///
/// // Assert
/// assert_eq!(error.disposition(), OperatorEscalationDisposition::PreEffectFailure);
/// assert_eq!(
///     error.refusal_detail(),
///     Some(&OperatorEscalationRefusalDetail::UnselectedIdentifier {
///         identifier: OperatorEscalationIdentifier::Ipc,
///     })
/// );
/// assert_eq!(error.member_identifier(), None);
/// assert_eq!(error.degraded_dependency(), DegradedDependencyKind::LocalIpcChannel);
/// assert_eq!(error.recovery_action(), OperatorRecoveryAction::RunGuidedRepair);
/// assert_eq!(error.escalated_capability(), Some(EscalatedCapabilityKind::ServiceLifecycle));
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct OperatorEscalationErrorParams {
    /// Closed typed failure pairing disposition, member source or refusal detail, and valid member attribution.
    pub failure: OperatorEscalationTypedFailure,
    /// Degraded outside dependency surfaced to the operator (`XA-04`).
    pub degraded_dependency: DegradedDependencyKind,
    /// Closed non-bypass safe recovery action bound to this failure (`XA-04`).
    pub recovery_action: OperatorRecoveryAction,
    /// Optional stage or compensation idempotency key active when the failure occurred.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional inner irreversible capability being reconciled or escalated (`XA-04`).
    pub escalated_capability: Option<EscalatedCapabilityKind>,
}
