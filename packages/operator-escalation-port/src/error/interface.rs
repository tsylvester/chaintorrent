//! Public capability constant, closed failure-disposition, cause-kind, and refusal-kind identifiers, closed refusal detail, opaque member-error alias, two-arm error cause, validation error, constructor parameters, and thread-safe [`OperatorEscalationError`] for [`super`].

use boundary_wrappers::idempotency_primitives::{ObservedSettlementOutcome, StageIdempotencyKey};

use crate::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationIdentifier, OperatorEscalationInputSlot, OperatorRecoveryAction,
};

pub use super::interface_infallible::{
    OperatorEscalationErrorParams, OperatorEscalationReplayDisposition,
    OperatorEscalationTypedFailure,
};

/// Canonical snake-case family capability identifier rendered at diagnostic output boundaries (`"operator_escalation"`, `XA-04`).
pub const OPERATOR_ESCALATION_CAPABILITY_NAME: &str = "operator_escalation";

/// Concrete-independent failure disposition classifying whether an operator-escalation failure preceded custody, settled after an effect, or remained unsettled in flight (`XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-DISPOSITION-NAME-SPELLING, BRANCH-DISPOSITION-PRE-EFFECT-TRUE, BRANCH-DISPOSITION-PRE-EFFECT-FALSE, BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-TRUE, BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE
/// // Contract: OperatorEscalationDisposition maps each variant to its canonical spelling, partitions pre-effect vs post/in-flight failures, and admits only boundary-compatible refusal kinds.
/// // Arrange: ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure paired with ReceiptForm, LiveLease, and ReplayedSettlement.
/// // Act: inspect name(), is_pre_effect(), and admits_refusal_kind() across the four dispositions.
/// // Assert: spellings match canonical snake-case names, ValueRefusal and PreEffectFailure are pre-effect while SettledPostEffectFailure and AmbiguousInFlightFailure are not, and admits_refusal_kind admits compatible pairs while rejecting incompatible and AmbiguousInFlightFailure refusals.
/// use operator_escalation_port::error::{
///     OperatorEscalationDisposition, OperatorEscalationRefusalKind,
/// };
///
/// // Arrange
/// let value_refusal = OperatorEscalationDisposition::ValueRefusal;
/// let pre_effect = OperatorEscalationDisposition::PreEffectFailure;
/// let settled = OperatorEscalationDisposition::SettledPostEffectFailure;
/// let in_flight = OperatorEscalationDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let spellings = [
///     value_refusal.name(),
///     pre_effect.name(),
///     settled.name(),
///     in_flight.name(),
/// ];
/// let pre_effect_flags = [
///     value_refusal.is_pre_effect(),
///     pre_effect.is_pre_effect(),
///     settled.is_pre_effect(),
///     in_flight.is_pre_effect(),
/// ];
/// let receipt_on_value =
///     value_refusal.admits_refusal_kind(OperatorEscalationRefusalKind::ReceiptForm);
/// let lease_on_value =
///     value_refusal.admits_refusal_kind(OperatorEscalationRefusalKind::LiveLease);
/// let lease_on_pre_effect =
///     pre_effect.admits_refusal_kind(OperatorEscalationRefusalKind::LiveLease);
/// let replay_on_settled =
///     settled.admits_refusal_kind(OperatorEscalationRefusalKind::ReplayedSettlement);
/// let replay_on_in_flight =
///     in_flight.admits_refusal_kind(OperatorEscalationRefusalKind::ReplayedSettlement);
///
/// // Assert
/// assert_eq!(
///     spellings,
///     [
///         "value_refusal",
///         "pre_effect_failure",
///         "settled_post_effect_failure",
///         "ambiguous_in_flight_failure",
///     ]
/// );
/// assert_eq!(pre_effect_flags, [true, true, false, false]);
/// assert!(receipt_on_value);
/// assert!(!lease_on_value);
/// assert!(lease_on_pre_effect);
/// assert!(replay_on_settled);
/// assert!(!replay_on_in_flight);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationDisposition {
    /// Payload, form, or replay refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight store custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Closed identifier classifying whether an [`OperatorEscalationError`] carries a live boxed adapter error or a closed family-level refusal detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationCauseKind {
    /// Live uniquely owned opaque member error (`"member_source"`).
    MemberSource,
    /// Closed family-level refusal detail (`"refusal_detail"`).
    RefusalDetail,
}

/// Closed identifier classifying every [`OperatorEscalationRefusalDetail`] variant for typed comparisons without string matching.
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-CAUSE-KIND-NAME-SPELLING, BRANCH-REFUSAL-KIND-NAME-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: OperatorEscalationCauseKind and OperatorEscalationRefusalKind expose strictly ascending ALL slices and canonical snake-case spellings.
/// // Arrange: OperatorEscalationCauseKind::ALL and OperatorEscalationRefusalKind::ALL.
/// // Act: inspect name() spellings and verify strict ascending Ord across ALL.
/// // Assert: every variant maps to its declared spelling and ALL is strictly ascending under Ord.
/// use operator_escalation_port::error::{
///     OperatorEscalationCauseKind, OperatorEscalationRefusalKind,
/// };
///
/// // Arrange
/// let cause_kinds = OperatorEscalationCauseKind::ALL;
/// let refusal_kinds = OperatorEscalationRefusalKind::ALL;
///
/// // Act
/// let cause_spellings = cause_kinds.map(OperatorEscalationCauseKind::name);
/// let refusal_spellings = refusal_kinds.map(OperatorEscalationRefusalKind::name);
///
/// // Assert
/// assert_eq!(cause_spellings, ["member_source", "refusal_detail"]);
/// assert!(cause_kinds[0] < cause_kinds[1]);
/// assert_eq!(
///     refusal_spellings,
///     [
///         "receipt_form_refusal",
///         "unselected_identifier",
///         "replayed_failure",
///         "live_lease_conflict",
///         "key_payload_mismatch",
///         "already_claimed_single_use_output",
///     ]
/// );
/// assert!(refusal_kinds.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationRefusalKind {
    /// Input product form refused at the family slot acceptance boundary (`"receipt_form_refusal"`).
    ReceiptForm,
    /// Requested member identifier was not selected in the admitted plan (`"unselected_identifier"`).
    UnselectedMember,
    /// Durable idempotency store replayed a settled observed-failure record (`"replayed_failure"`).
    ReplayedSettlement,
    /// Durable idempotency store reported an active non-lapsed lease conflict (`"live_lease_conflict"`).
    LiveLease,
    /// Replayed idempotency key presented a diverging input payload fingerprint (`"key_payload_mismatch"`).
    KeyPayload,
    /// Settled single-use output slot was already claimed and erased (`"already_claimed_single_use_output"`).
    AlreadyClaimedOutput,
}

/// Closed family-level refusal detail where no live concrete or adapter member error exists (`XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-REFUSAL-DETAIL-KIND-AND-NAME
/// // Contract: OperatorEscalationRefusalDetail projects each variant onto its corresponding OperatorEscalationRefusalKind and canonical spelling.
/// // Arrange: ReceiptFormRefusal over (IncidentAlert, HostProcessUnresolvableLease) and LiveLeaseConflict.
/// // Act: inspect kind() and name() on both refusal details.
/// // Assert: ReceiptFormRefusal yields (ReceiptForm, "receipt_form_refusal") and LiveLeaseConflict yields (LiveLease, "live_lease_conflict").
/// use operator_escalation_port::declaration::{
///     OperatorEscalationAlertFormDescriptor, OperatorEscalationInputSlot,
/// };
/// use operator_escalation_port::error::{
///     OperatorEscalationRefusalDetail, OperatorEscalationRefusalKind,
/// };
///
/// // Arrange
/// let receipt_refusal = OperatorEscalationRefusalDetail::ReceiptFormRefusal {
///     expected_slot: OperatorEscalationInputSlot::IncidentAlert,
///     received_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
/// };
/// let lease_refusal = OperatorEscalationRefusalDetail::LiveLeaseConflict;
///
/// // Act
/// let receipt_projection = (receipt_refusal.kind(), receipt_refusal.name());
/// let lease_projection = (lease_refusal.kind(), lease_refusal.name());
///
/// // Assert
/// assert_eq!(
///     receipt_projection,
///     (OperatorEscalationRefusalKind::ReceiptForm, "receipt_form_refusal")
/// );
/// assert_eq!(
///     lease_projection,
///     (OperatorEscalationRefusalKind::LiveLease, "live_lease_conflict")
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorEscalationRefusalDetail {
    /// Input alert product form was not accepted for `expected_slot`.
    ReceiptFormRefusal {
        /// Closed input slot rejecting `received_form`.
        expected_slot: OperatorEscalationInputSlot,
        /// Closed alert form descriptor carried on the rejected product.
        received_form: OperatorEscalationAlertFormDescriptor,
    },
    /// Requested member `identifier` was not selected in the admitted plan.
    UnselectedIdentifier {
        /// Unselected [`OperatorEscalationIdentifier`].
        identifier: OperatorEscalationIdentifier,
    },
    /// Durable idempotency store replayed a settled observed-failure record carrying zero stored errors or codes.
    ReplayedFailure {
        /// Narrowed lease-fenced data-only [`ObservedSettlementOutcome`].
        outcome: ObservedSettlementOutcome,
    },
    /// Durable idempotency store reported an active non-lapsed lease conflict.
    LiveLeaseConflict,
    /// Replayed idempotency key presented a diverging input payload fingerprint.
    KeyPayloadMismatch,
    /// Settled single-use output slot was already claimed and erased.
    AlreadyClaimedSingleUseOutput,
}

/// Uniquely owned thread-safe opaque member-error handle carrying a concrete's or adapter's typed error without `Arc` or `Rc` sharing.
pub type OpaqueOperatorEscalationMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Closed two-arm cause carried inside [`OperatorEscalationError`] (`!Clone`, `Send + Sync + 'static`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-CAUSE-INSPECT-MEMBER-SOURCE, BRANCH-CAUSE-INSPECT-REFUSAL-DETAIL, BRANCH-CAUSE-DEBUG-SECRET-FREE, BRANCH-CAUSE-EQ-BOTH-MEMBER-SOURCES, BRANCH-CAUSE-EQ-BOTH-REFUSAL-DETAILS, BRANCH-CAUSE-EQ-DISTINCT-ARMS
/// // Contract: OperatorEscalationErrorCause renders MemberSource Debug output as "<opaque_member_source>" without formatting boxed payloads, exposes typed accessors, and implements outer equality.
/// // Arrange: two MemberSource causes wrapping distinct OperatorEscalationDeclarationError values and two RefusalDetail causes.
/// // Act: inspect kind(), refusal_detail(), member_source(), Debug output, and PartialEq comparisons.
/// // Assert: MemberSource exposes MemberSource kind, None refusal_detail, Some member_source, and "<opaque_member_source>" Debug text omitting untrusted boundary text, RefusalDetail exposes RefusalDetail kind, Some(&LiveLeaseConflict) refusal_detail, and None member_source, both MemberSource causes compare outer-equal, matching RefusalDetail causes compare equal, and cross-arm causes compare unequal.
/// use operator_escalation_port::declaration::{
///     OperatorEscalationDeclarationError, OperatorEscalationDomain,
/// };
/// use operator_escalation_port::error::{
///     OperatorEscalationCauseKind, OperatorEscalationErrorCause,
///     OperatorEscalationRefusalDetail,
/// };
///
/// // Arrange
/// let first_member = OperatorEscalationErrorCause::MemberSource(Box::new(
///     OperatorEscalationDeclarationError::UnknownIdentifierName {
///         domain: OperatorEscalationDomain::RecoveryAction,
///         unrecognized_name: "RAW_UNTRUSTED_TEXT".to_owned(),
///     },
/// ));
/// let second_member = OperatorEscalationErrorCause::MemberSource(Box::new(
///     OperatorEscalationDeclarationError::EmptyAcceptedAlertForms,
/// ));
/// let lease_refusal = OperatorEscalationErrorCause::RefusalDetail(
///     OperatorEscalationRefusalDetail::LiveLeaseConflict,
/// );
/// let matching_lease_refusal = OperatorEscalationErrorCause::RefusalDetail(
///     OperatorEscalationRefusalDetail::LiveLeaseConflict,
/// );
///
/// // Act
/// let debug_text = format!("{first_member:?}");
///
/// // Assert
/// assert_eq!(first_member.kind(), OperatorEscalationCauseKind::MemberSource);
/// assert!(first_member.refusal_detail().is_none());
/// assert!(first_member.member_source().is_some());
/// assert!(debug_text.contains("<opaque_member_source>"));
/// assert!(!debug_text.contains("RAW_UNTRUSTED_TEXT"));
/// assert_eq!(lease_refusal.kind(), OperatorEscalationCauseKind::RefusalDetail);
/// assert_eq!(
///     lease_refusal.refusal_detail(),
///     Some(&OperatorEscalationRefusalDetail::LiveLeaseConflict)
/// );
/// assert!(lease_refusal.member_source().is_none());
/// assert_eq!(first_member, second_member);
/// assert_eq!(lease_refusal, matching_lease_refusal);
/// assert_ne!(first_member, lease_refusal);
/// ```
pub enum OperatorEscalationErrorCause {
    /// Live concrete or adapter member error carried unchanged as a uniquely owned opaque source.
    MemberSource(OpaqueOperatorEscalationMemberError),
    /// Closed family-level refusal detail where no live member error exists.
    RefusalDetail(OperatorEscalationRefusalDetail),
}

/// Secret-free validation error returned by [`OperatorEscalationError::try_new`] when a disposition or unselected-member context violates family error invariants.
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-VALIDATION-ERROR-DISPLAY, BRANCH-VALIDATION-ERROR-SOURCE-NONE, BRANCH-ERROR-TRY-NEW-INCOMPATIBLE-REFUSAL-DISPOSITION, BRANCH-ERROR-TRY-NEW-UNEXPECTED-MEMBER-ON-UNSELECTED-IDENTIFIER
/// // Contract: OperatorEscalationError::try_new refuses incompatible refusal dispositions and active member_identifier context on UnselectedIdentifier with OperatorEscalationErrorValidationError, which formats secret-free Display text and reports None from Error::source.
/// // Arrange: AmbiguousInFlightFailure paired with LiveLeaseConflict and PreEffectFailure UnselectedIdentifier paired with Some(Ipc) in OperatorEscalationErrorConstructorParams.
/// // Act: invoke OperatorEscalationError::try_new on both parameter bundles and inspect the returned validation errors' Display text and Error::source.
/// // Assert: try_new returns Err(IncompatibleRefusalDisposition) and Err(UnexpectedMemberOnUnselectedIdentifier), Display names canonical spellings, and source() is None on both errors.
/// use std::error::Error;
/// use operator_escalation_port::declaration::{
///     DegradedDependencyKind, OperatorEscalationIdentifier, OperatorRecoveryAction,
/// };
/// use operator_escalation_port::error::{
///     OperatorEscalationDisposition, OperatorEscalationError,
///     OperatorEscalationErrorCause, OperatorEscalationErrorConstructorParams,
///     OperatorEscalationErrorValidationError, OperatorEscalationRefusalDetail,
///     OperatorEscalationRefusalKind,
/// };
///
/// // Arrange
/// let incompatible_params = OperatorEscalationErrorConstructorParams {
///     disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
///     cause: OperatorEscalationErrorCause::RefusalDetail(
///         OperatorEscalationRefusalDetail::LiveLeaseConflict,
///     ),
///     degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///     member_identifier: None,
///     idempotency_key: None,
///     escalated_capability: None,
/// };
/// let unexpected_member_params = OperatorEscalationErrorConstructorParams {
///     disposition: OperatorEscalationDisposition::PreEffectFailure,
///     cause: OperatorEscalationErrorCause::RefusalDetail(
///         OperatorEscalationRefusalDetail::UnselectedIdentifier {
///             identifier: OperatorEscalationIdentifier::Ipc,
///         },
///     ),
///     degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///     member_identifier: Some(OperatorEscalationIdentifier::Ipc),
///     idempotency_key: None,
///     escalated_capability: None,
/// };
///
/// // Act
/// let incompatible_res = OperatorEscalationError::try_new(incompatible_params);
/// let unexpected_member_res = OperatorEscalationError::try_new(unexpected_member_params);
/// let expected_incompatible =
///     OperatorEscalationErrorValidationError::IncompatibleRefusalDisposition {
///         disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
///         refusal_kind: OperatorEscalationRefusalKind::LiveLease,
///     };
/// let expected_unexpected_member =
///     OperatorEscalationErrorValidationError::UnexpectedMemberOnUnselectedIdentifier {
///         context_identifier: OperatorEscalationIdentifier::Ipc,
///         refusal_identifier: OperatorEscalationIdentifier::Ipc,
///     };
///
/// // Assert
/// assert_eq!(incompatible_res, Err(expected_incompatible));
/// assert!(expected_incompatible.to_string().contains("ambiguous_in_flight_failure"));
/// assert!(expected_incompatible.to_string().contains("live_lease_conflict"));
/// assert!(expected_incompatible.source().is_none());
/// assert_eq!(unexpected_member_res, Err(expected_unexpected_member));
/// assert!(expected_unexpected_member.to_string().contains("operator_escalation_ipc"));
/// assert!(expected_unexpected_member.source().is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorEscalationErrorValidationError {
    /// Supplied [`OperatorEscalationDisposition`] does not admit `refusal_kind`.
    IncompatibleRefusalDisposition {
        /// Rejected failure disposition.
        disposition: OperatorEscalationDisposition,
        /// Closed refusal kind incompatible with `disposition`.
        refusal_kind: OperatorEscalationRefusalKind,
    },
    /// Active `member_identifier` context was supplied alongside [`OperatorEscalationRefusalDetail::UnselectedIdentifier`].
    UnexpectedMemberOnUnselectedIdentifier {
        /// Unexpected active member identifier supplied on `OperatorEscalationErrorConstructorParams::member_identifier`.
        context_identifier: OperatorEscalationIdentifier,
        /// Unselected member identifier carried inside `UnselectedIdentifier`.
        refusal_identifier: OperatorEscalationIdentifier,
    },
}

/// Owned constructor parameters consumed by [`OperatorEscalationError::try_new`].
#[derive(Debug, PartialEq, Eq)]
pub struct OperatorEscalationErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: OperatorEscalationDisposition,
    /// Closed two-arm opaque member source or family-level refusal detail.
    pub cause: OperatorEscalationErrorCause,
    /// Degraded outside dependency surfaced to the operator (`XA-04`).
    pub degraded_dependency: DegradedDependencyKind,
    /// Closed non-bypass safe recovery action bound to this failure (`XA-04`).
    pub recovery_action: OperatorRecoveryAction,
    /// Optional member identifier active when the failure occurred.
    pub member_identifier: Option<OperatorEscalationIdentifier>,
    /// Optional stage or compensation idempotency key active when the failure occurred.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional inner irreversible capability being reconciled or escalated (`XA-04`).
    pub escalated_capability: Option<EscalatedCapabilityKind>,
}

/// Two-arm return type for [`OperatorEscalationError::try_new`].
pub type OperatorEscalationErrorTryNewReturn =
    Result<OperatorEscalationError, OperatorEscalationErrorValidationError>;

/// Uniquely owned thread-safe (`Send + Sync + 'static`, `!Clone`) family error for `operator-escalation-port` binding disposition, opaque member source or refusal detail, degraded dependency, and non-bypass recovery action (`XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-ERROR-TRY-NEW-VALID, BRANCH-ERROR-INSPECT-PROPERTIES, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-HIT, BRANCH-ERROR-OUTER-EQUALITY, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-STD-SOURCE-MEMBER
/// // Contract: OperatorEscalationError::try_new seals validated failure classifications and opaque member sources, supports typed reference downcasting and outer equality, and renders secret-free Display diagnostics naming "operator_escalation".
/// // Arrange: construct OperatorEscalationError wrapping SecretWrapperError::EmptyDigestKey and an outer_equal_peer wrapping SecretWrapperError::ZeroDeclaredByteLength with identical degraded_dependency, recovery_action, member_identifier, and escalated_capability.
/// // Act: inspect accessors, downcast the opaque member source, compare error with outer_equal_peer, format Display text, and inspect Error::source.
/// // Assert: accessors match sealed values, downcast_member_source_ref recovers &SecretWrapperError::EmptyDigestKey, error equals outer_equal_peer, OPERATOR_ESCALATION_CAPABILITY_NAME equals "operator_escalation", Display includes "capability=operator_escalation" and "cause=member_source", and Error::source upcasts the boxed error.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretWrapperError;
/// use operator_escalation_port::declaration::{
///     DegradedDependencyKind, EscalatedCapabilityKind, OperatorEscalationIdentifier,
///     OperatorRecoveryAction,
/// };
/// use operator_escalation_port::error::{
///     OPERATOR_ESCALATION_CAPABILITY_NAME, OperatorEscalationCauseKind,
///     OperatorEscalationDisposition, OperatorEscalationError,
///     OperatorEscalationErrorCause, OperatorEscalationErrorConstructorParams,
///     OperatorEscalationErrorValidationError,
/// };
///
/// // Arrange
/// let error = OperatorEscalationError::try_new(OperatorEscalationErrorConstructorParams {
///     disposition: OperatorEscalationDisposition::PreEffectFailure,
///     cause: OperatorEscalationErrorCause::MemberSource(Box::new(
///         SecretWrapperError::EmptyDigestKey,
///     )),
///     degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///     member_identifier: Some(OperatorEscalationIdentifier::Ipc),
///     idempotency_key: None,
///     escalated_capability: Some(EscalatedCapabilityKind::FilesystemCommit),
/// })?;
/// let outer_equal_peer = OperatorEscalationError::try_new(
///     OperatorEscalationErrorConstructorParams {
///         disposition: OperatorEscalationDisposition::PreEffectFailure,
///         cause: OperatorEscalationErrorCause::MemberSource(Box::new(
///             SecretWrapperError::ZeroDeclaredByteLength,
///         )),
///         degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///         recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///         member_identifier: Some(OperatorEscalationIdentifier::Ipc),
///         idempotency_key: None,
///         escalated_capability: Some(EscalatedCapabilityKind::FilesystemCommit),
///     },
/// )?;
///
/// // Act
/// let recovered = error.downcast_member_source_ref::<SecretWrapperError>();
/// let rendered = error.to_string();
///
/// // Assert
/// assert_eq!(error.disposition(), OperatorEscalationDisposition::PreEffectFailure);
/// assert_eq!(error.cause().kind(), OperatorEscalationCauseKind::MemberSource);
/// assert_eq!(error.cause_kind(), OperatorEscalationCauseKind::MemberSource);
/// assert_eq!(error.refusal_detail(), None);
/// assert_eq!(error.refusal_kind(), None);
/// assert_eq!(error.degraded_dependency(), DegradedDependencyKind::LocalIpcChannel);
/// assert_eq!(error.recovery_action(), OperatorRecoveryAction::RunGuidedRepair);
/// assert_eq!(error.member_identifier(), Some(OperatorEscalationIdentifier::Ipc));
/// assert_eq!(error.idempotency_key(), None);
/// assert_eq!(error.escalated_capability(), Some(EscalatedCapabilityKind::FilesystemCommit));
/// assert!(error.member_source().is_some());
/// assert_eq!(recovered, Some(&SecretWrapperError::EmptyDigestKey));
/// assert_eq!(error, outer_equal_peer);
/// assert_eq!(OPERATOR_ESCALATION_CAPABILITY_NAME, "operator_escalation");
/// assert!(rendered.contains("capability=operator_escalation"));
/// assert!(rendered.contains("cause=member_source"));
/// assert!(error.source().is_some());
/// # Ok::<(), OperatorEscalationErrorValidationError>(())
/// ```
#[derive(Debug)]
pub struct OperatorEscalationError {
    pub(super) disposition: OperatorEscalationDisposition,
    pub(super) cause: OperatorEscalationErrorCause,
    pub(super) degraded_dependency: DegradedDependencyKind,
    pub(super) recovery_action: OperatorRecoveryAction,
    pub(super) member_identifier: Option<OperatorEscalationIdentifier>,
    pub(super) idempotency_key: Option<StageIdempotencyKey>,
    pub(super) escalated_capability: Option<EscalatedCapabilityKind>,
}
