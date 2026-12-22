//! Public opaque-source aliases, closed disposition/recovery/cause-kind identifiers, closed refusal detail, constructor parameter structs, and uniquely owned thread-safe [`PublisherProofError`] surface for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::{
    PackageProvenanceAvailability, PublisherProofDeclarationError,
    PublisherProofEvidenceFormDescriptor, PublisherProofIdentifier, PublisherProofInputSlot,
    PublisherProofPurpose, PublisherProofVerdictFormDescriptor,
};

/// Uniquely owned thread-safe opaque concrete or adapter member error carried inside [`PublisherProofError`].
pub type OpaqueMemberError = Box<dyn Error + Send + Sync + 'static>;

/// Shared borrow of an opaque member error returned for reference inspection and standard downcasting.
pub type OpaqueMemberErrorRef<'a> = &'a (dyn Error + Send + Sync + 'static);

/// Concrete-independent failure disposition shared across every `publisher-proof-port` member (`PC-01`, `PC-02`, `PC-03`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-DISPOSITION-SPELLING-AND-CODE, BRANCH-DISPOSITION-SAFE-RETRY-ADMITTED, BRANCH-DISPOSITION-SAFE-RETRY-REFUSED
/// // Contract: PublisherProofDisposition exposes strictly ascending ALL/wire_code order, canonical spellings, and safe retry solely on PreEffectFailure.
/// // Arrange: take PublisherProofDisposition::ALL.
/// // Act: inspect adjacent Ord/wire_code pairs, name()/wire_code() on ValueRefusal and PreEffectFailure, and allows_safe_retry() across all four variants.
/// // Assert: ALL has 4 variants in strictly ascending Ord and nonzero wire_code order, ValueRefusal and PreEffectFailure spellings/codes match, and allows_safe_retry() is true solely for PreEffectFailure.
/// use publisher_proof_port::error::PublisherProofDisposition;
///
/// // Arrange
/// let all = PublisherProofDisposition::ALL;
///
/// // Act
/// let retry_flags: Vec<(PublisherProofDisposition, bool)> = all
///     .iter()
///     .copied()
///     .map(|variant| (variant, variant.allows_safe_retry()))
///     .collect();
///
/// // Assert
/// assert_eq!(all.len(), 4);
/// assert!(all[0].wire_code() > 0_u8);
/// for pair in all.windows(2) {
///     assert!(pair[0] < pair[1]);
///     assert!(pair[0].wire_code() < pair[1].wire_code());
/// }
/// assert_eq!(PublisherProofDisposition::ValueRefusal.name(), "value_refusal");
/// assert_eq!(PublisherProofDisposition::ValueRefusal.wire_code(), 1_u8);
/// assert_eq!(PublisherProofDisposition::PreEffectFailure.name(), "pre_effect_failure");
/// assert_eq!(PublisherProofDisposition::PreEffectFailure.wire_code(), 2_u8);
/// assert_eq!(
///     retry_flags,
///     vec![
///         (PublisherProofDisposition::ValueRefusal, false),
///         (PublisherProofDisposition::PreEffectFailure, true),
///         (PublisherProofDisposition::SettledPostEffectFailure, false),
///         (PublisherProofDisposition::AmbiguousInFlightFailure, false),
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofDisposition {
    /// Payload, proof-strength, posture, or authoritative service refusal with zero irreversible effect (`"value_refusal"`, `1`).
    ValueRefusal,
    /// Transient pre-effect failure before any irreversible custody entry (`"pre_effect_failure"`, `2`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`, `3`).
    SettledPostEffectFailure,
    /// Unsettled in-flight ambiguity requiring inspection rather than blind retry (`"ambiguous_in_flight_failure"`, `4`).
    AmbiguousInFlightFailure,
}

/// Typed non-bypass safe recovery identifier carried through control surfaces and rendered at output and instrumentation boundaries (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofRecoveryAction {
    /// Re-authenticate or re-encode and resubmit valid proof evidence (`"reauthenticate_and_resubmit_proof"`, `1`).
    ReauthenticateAndResubmitProof,
    /// Supply stronger Sigstore provenance proof where provenance applies (`"provide_stronger_provenance_proof"`, `2`).
    ProvideStrongerProvenanceProof,
    /// Align explicit-publisher versus First Finder escrow authority posture (`"correct_authority_posture"`, `3`).
    CorrectAuthorityPosture,
    /// Reconcile admitted plan parameters, selected member identifier, and slot or verdict form contracts (`"reconcile_plan_and_form_contract"`, `4`).
    ReconcilePlanAndFormContract,
    /// Retry safely with bounded backoff after a pre-effect failure or lease contention (`"retry_safely_with_backoff"`, `5`).
    RetrySafelyWithBackoff,
    /// Inspect the settled outcome record and escalate rather than retrying blindly (`"inspect_settled_outcome_and_escalate"`, `6`).
    InspectSettledOutcomeAndEscalate,
}

/// Closed discriminator distinguishing an opaque concrete/adapter member source from a closed family-level refusal detail without exposing private storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofErrorCauseKind {
    /// Uniquely owned opaque concrete or adapter member error (`"member_source"`, `1`).
    MemberSource,
    /// Closed family-level [`PublisherProofRefusalDetail`] (`"refusal_detail"`, `2`).
    RefusalDetail,
}

/// Closed family-level refusal detail classifying receipt-form, selection, proof-strength, authority-posture, verdict-form, declaration, lease/key, and replayed-failure refusals without raw secrets (`PC-01`, `PC-02`, `PC-03`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, PC-03, XA-04, BRANCH-REFUSAL-RECOVERY-STRONGER-PROVENANCE, BRANCH-REFUSAL-RECOVERY-AUTHORITY-POSTURE, BRANCH-REFUSAL-DISPLAY-SECRET-FREE
/// // Contract: strength and authority-posture refusals map to their typed safe recovery actions and render canonical secret-free Display text.
/// // Arrange: construct ProvenanceRequired and AuthorityPostureMismatch refusal details.
/// // Act: project recovery_action() and format via Display.
/// // Assert: ProvenanceRequired yields ProvideStrongerProvenanceProof, AuthorityPostureMismatch yields CorrectAuthorityPosture, and Display contains canonical spellings.
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use publisher_proof_port::declaration::{
///     PackageProvenanceAvailability, PublisherProofIdentifier, PublisherProofPurpose,
/// };
/// use publisher_proof_port::error::{
///     PublisherProofRecoveryAction, PublisherProofRefusalDetail,
/// };
///
/// // Arrange
/// let provenance_refusal = PublisherProofRefusalDetail::ProvenanceRequired {
///     availability: PackageProvenanceAvailability::Available,
///     presented_identifier: PublisherProofIdentifier::MaintainerOauth,
/// };
/// let posture_refusal = PublisherProofRefusalDetail::AuthorityPostureMismatch {
///     purpose: PublisherProofPurpose::ExplicitPublishing,
///     expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///     actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
/// };
///
/// // Act
/// let provenance_action = provenance_refusal.recovery_action();
/// let posture_action = posture_refusal.recovery_action();
/// let provenance_text = provenance_refusal.to_string();
/// let posture_text = posture_refusal.to_string();
///
/// // Assert
/// assert_eq!(provenance_action, PublisherProofRecoveryAction::ProvideStrongerProvenanceProof);
/// assert_eq!(posture_action, PublisherProofRecoveryAction::CorrectAuthorityPosture);
/// assert!(provenance_text.contains("provenance_available"));
/// assert!(provenance_text.contains("maintainer_oauth"));
/// assert!(posture_text.contains("explicit_publishing"));
/// assert!(posture_text.contains("explicit_publisher"));
/// assert!(posture_text.contains("first_finder_escrow"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublisherProofRefusalDetail {
    /// Received evidence form descriptor disagreed with the accepted input slot form.
    ReceiptFormRefusal {
        /// Accepted input slot whose form contract was violated.
        expected_slot: PublisherProofInputSlot,
        /// Expected evidence form descriptor admitted for the slot.
        expected_form: PublisherProofEvidenceFormDescriptor,
        /// Actual evidence form descriptor received at the slot.
        actual_form: PublisherProofEvidenceFormDescriptor,
    },
    /// Requested member identifier was absent from `deps` or unselected by the admitted plan.
    UnselectedIdentifier {
        /// Unselected family member identifier.
        identifier: PublisherProofIdentifier,
    },
    /// Data-only settled-failure observation replayed from durable idempotency custody without reconstructing any member error.
    ReplayedFailure {
        /// Data-only settled observation record from [`boundary_wrappers::idempotency_primitives`].
        outcome: ObservedSettlementOutcome,
    },
    /// An in-flight lease already holds custody for the stage key.
    LiveLeaseConflict,
    /// A reused stage idempotency key disagreed with the recorded input fingerprint.
    KeyPayloadMismatch,
    /// A settled single-use output was already claimed under the stage key.
    AlreadyClaimedSingleUseOutput,
    /// Receipt-decode, verdict-encode, or declaration-invariant error propagated unchanged from [`crate::declaration`].
    Declaration(PublisherProofDeclarationError),
    /// Presented proof class ranked below the plan's minimum required strength class (`PC-01`, `PC-03`).
    InsufficientProofStrength {
        /// Minimum required claim proof class from the admitted plan.
        minimum_proof_class: ClaimProofClassIdentifier,
        /// Presented claim proof class ranking below `minimum_proof_class`.
        presented_proof_class: ClaimProofClassIdentifier,
    },
    /// Weaker maintainer-OAuth fallback was presented for a package where Sigstore provenance is available (`PC-01`, `PC-03`).
    ProvenanceRequired {
        /// Per-package Sigstore provenance availability fixed in plan parameters.
        availability: PackageProvenanceAvailability,
        /// Weaker member identifier presented despite available provenance.
        presented_identifier: PublisherProofIdentifier,
    },
    /// Authority posture conflicted with proof purpose, preventing First Finder escrow records from conferring explicit publisher rights and vice versa (`PC-01`, `PC-02`).
    AuthorityPostureMismatch {
        /// Verification purpose governing the required authority posture.
        purpose: PublisherProofPurpose,
        /// Expected authority posture (`purpose.required_authority_posture()`).
        expected_posture: DeploymentAuthorityPosture,
        /// Actual conflicting authority posture supplied.
        actual_posture: DeploymentAuthorityPosture,
    },
    /// Port returned a verdict product whose form descriptor disagreed with the accepted evidence form's `emitted_verdict_form()`.
    EmittedVerdictFormMismatch {
        /// Expected verdict form descriptor projected from the accepted evidence form.
        expected_form: PublisherProofVerdictFormDescriptor,
        /// Actual verdict form descriptor returned by the port.
        actual_form: PublisherProofVerdictFormDescriptor,
    },
}

/// Constructor parameters for building a [`PublisherProofError`] from a uniquely owned opaque concrete or adapter member error.
#[derive(Debug)]
pub struct PublisherProofMemberSourceErrorParams {
    /// Concrete-independent failure disposition classifying the member failure.
    pub disposition: PublisherProofDisposition,
    /// Closed family member identifier from which `source` originated.
    pub member_identifier: PublisherProofIdentifier,
    /// Uniquely owned thread-safe opaque concrete or adapter member error.
    pub source: OpaqueMemberError,
}

/// Constructor parameters for building a [`PublisherProofError`] from a closed family-level [`PublisherProofRefusalDetail`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherProofRefusalErrorParams {
    /// Concrete-independent failure disposition classifying the refusal.
    pub disposition: PublisherProofDisposition,
    /// Optional active family member identifier associated with the refusal.
    pub member_identifier: Option<PublisherProofIdentifier>,
    /// Closed family-level refusal detail carrying zero raw secrets.
    pub detail: PublisherProofRefusalDetail,
}

pub(super) enum PublisherProofErrorCause {
    MemberSource(OpaqueMemberError),
    RefusalDetail(PublisherProofRefusalDetail),
}

/// Uniquely owned thread-safe concrete-independent family error shared by every `publisher-proof-port` member (`PC-01`, `PC-02`, `PC-03`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-03, XA-04, BRANCH-ERROR-FROM-MEMBER-SOURCE, BRANCH-ERROR-FROM-REFUSAL-DETAIL, BRANCH-ERROR-ACCESSORS-MEMBER-SOURCE, BRANCH-ERROR-ACCESSORS-REFUSAL-DETAIL, BRANCH-ERROR-DOWNCAST-MATCH, BRANCH-ERROR-RECOVERY-MEMBER-PRE-EFFECT, BRANCH-ERROR-RECOVERY-DELEGATE-REFUSAL, BRANCH-ERROR-EQ-MEMBER-SOURCES, BRANCH-ERROR-SOURCE-MEMBER, BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE
/// // Contract: PublisherProofError preserves opaque member sources for reference downcasting, exposes refusal-detail accessors and delegated recovery, stops equality at the opaque boundary, and renders secret-free Display and Debug diagnostics.
/// // Arrange: construct two member-source PreEffectFailure errors and one InsufficientProofStrength refusal error.
/// // Act: inspect accessors on both errors, downcast the opaque member error, compare outer equality, read Error::source, query recovery_action(), and format Display and Debug.
/// // Assert: member_err and refusal_err accessors match, member_err.source() is Some, downcast recovers ExampleMemberFailure(7), member_err equals same_outer_err, member_err recovery is RetrySafelyWithBackoff, refusal_err recovery delegates to ProvideStrongerProvenanceProof, and Display/Debug contain capability and recovery spellings.
/// use std::error::Error;
/// use std::fmt::{Display, Formatter};
///
/// use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
/// use publisher_proof_port::declaration::PublisherProofIdentifier;
/// use publisher_proof_port::error::{
///     PublisherProofDisposition, PublisherProofError, PublisherProofErrorCauseKind,
///     PublisherProofMemberSourceErrorParams, PublisherProofRecoveryAction,
///     PublisherProofRefusalDetail, PublisherProofRefusalErrorParams,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct ExampleMemberFailure(u16);
///
/// impl Display for ExampleMemberFailure {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         write!(f, "example_member_failure({})", self.0)
///     }
/// }
///
/// impl Error for ExampleMemberFailure {}
///
/// // Arrange
/// let member_err = PublisherProofError::from_member_source(PublisherProofMemberSourceErrorParams {
///     disposition: PublisherProofDisposition::PreEffectFailure,
///     member_identifier: PublisherProofIdentifier::Provenance,
///     source: Box::new(ExampleMemberFailure(7)),
/// });
/// let same_outer_err = PublisherProofError::from_member_source(PublisherProofMemberSourceErrorParams {
///     disposition: PublisherProofDisposition::PreEffectFailure,
///     member_identifier: PublisherProofIdentifier::Provenance,
///     source: Box::new(ExampleMemberFailure(9)),
/// });
/// let expected_detail = PublisherProofRefusalDetail::InsufficientProofStrength {
///     minimum_proof_class: ClaimProofClassIdentifier::Provenance,
///     presented_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
/// };
/// let refusal_err = PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
///     disposition: PublisherProofDisposition::ValueRefusal,
///     member_identifier: Some(PublisherProofIdentifier::MaintainerOauth),
///     detail: expected_detail.clone(),
/// });
///
/// // Act
/// let downcast = member_err.downcast_member_source_ref::<ExampleMemberFailure>();
/// let member_display = member_err.to_string();
/// let member_debug = format!("{member_err:?}");
/// let member_action = member_err.recovery_action();
/// let refusal_action = refusal_err.recovery_action();
///
/// // Assert
/// assert_eq!(member_err.disposition(), PublisherProofDisposition::PreEffectFailure);
/// assert_eq!(member_err.member_identifier(), Some(PublisherProofIdentifier::Provenance));
/// assert_eq!(member_err.cause_kind(), PublisherProofErrorCauseKind::MemberSource);
/// assert_eq!(member_err.refusal_detail(), None);
/// assert!(member_err.member_source().is_some());
/// assert!(member_err.source().is_some());
/// assert_eq!(downcast, Some(&ExampleMemberFailure(7)));
/// assert_eq!(member_err, same_outer_err);
/// assert_eq!(member_action, PublisherProofRecoveryAction::RetrySafelyWithBackoff);
/// assert!(member_display.contains("publisher_proof"));
/// assert!(member_display.contains("retry_safely_with_backoff"));
/// assert!(member_debug.contains("publisher_proof"));
/// assert!(member_debug.contains("retry_safely_with_backoff"));
/// assert_eq!(refusal_err.disposition(), PublisherProofDisposition::ValueRefusal);
/// assert_eq!(refusal_err.member_identifier(), Some(PublisherProofIdentifier::MaintainerOauth));
/// assert_eq!(refusal_err.cause_kind(), PublisherProofErrorCauseKind::RefusalDetail);
/// assert!(refusal_err.member_source().is_none());
/// assert_eq!(refusal_err.refusal_detail(), Some(&expected_detail));
/// assert_eq!(refusal_action, PublisherProofRecoveryAction::ProvideStrongerProvenanceProof);
/// ```
pub struct PublisherProofError {
    pub(super) disposition: PublisherProofDisposition,
    pub(super) member_identifier: Option<PublisherProofIdentifier>,
    pub(super) cause: PublisherProofErrorCause,
}
